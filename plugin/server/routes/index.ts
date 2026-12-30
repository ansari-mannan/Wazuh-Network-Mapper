// The plugin's HTTP API: the graph and the other files beside it, starting a
// scan, its status, schedule and history, liveness, critical assets and
// recommendation statuses.
import { promises as fs } from 'fs';
import { schema } from '@osd/config-schema';
import { HttpAuth, IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import { LivenessResponse, ResetResponse, ScanState } from '../../common';
import { configuredChecks, VulnmapperConfig } from '../config';
import { livenessPath } from '../liveness';
import { forgetScan, getScan, nmapStatus, runExclusive, startScan, stopBackgroundScan } from '../scan';
import { scheduleBody, Scheduler } from '../schedule';
import { historyDir, historyParams, readChanges, readIndex } from '../history';
import { attackPathsFilePath, fileTimes, recomputeAttackPaths, targetsFilePath, updateTarget, vulnerabilitiesFilePath } from '../targets';
import { placementRefusal, readPlacements, savePlacement } from '../placements';
import { applyRecommendationStatus, readRecommendations, recommendationsFilePath } from '../recommendations';
import { resetBody, resetRefusal, resetScanData } from '../reset';
import { withFileLock, writeFileAtomic } from '../fsutil';
import { NVD_KEY_SHAPE, NVD_TEST_URL, nvdKeyStatus, removeNvdKey, saveNvdKey, testNvdKey, withNvdKey } from '../nvdKey';

/** Who sent the request, when the security plugin says so; one line, for the log. */
function userName(auth: Pick<HttpAuth, 'get'> | null, request: OpenSearchDashboardsRequest): string | null {
  const state = auth?.get(request).state as { authInfo?: { user_name?: unknown } } | null | undefined;
  const name = state?.authInfo?.user_name;
  return typeof name === 'string' && name ? name.replace(/[^\x20-\x7e]/g, '?').slice(0, 128) : null;
}

export function defineRoutes(
  router: IRouter,
  config: VulnmapperConfig,
  logger: Logger,
  scheduler: Scheduler | null = null,
  nvdTestUrl = NVD_TEST_URL, // tests: a fake NVD
  auth: Pick<HttpAuth, 'get'> | null = null
) {
  const notConfigured = (key: string) => ({
    statusCode: 500,
    body: { message: `vulnmapper.${key} is not set in opensearch_dashboards.yml` },
  });

  // The scan state, with the defaults the scan form starts from.
  const scanBody = (): ScanState => ({
    ...getScan(),
    defaults: configuredChecks(config),
    seeds: config.seeds,
  });

  // The graph is read fresh from disk on every request so the file the scanner
  // writes stays the single source of truth.
  // The file's mtime is returned in a header for the "where the graph came from" view.
  router.get(
    { path: '/api/vulnmapper/graph', validate: false },
    async (context, request, response) => {
      const graphPath = config.graphPath;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      let data: string;
      let mtime: Date;
      try {
        [data, { mtime }] = await Promise.all([
          fs.readFile(graphPath, 'utf-8'),
          fs.stat(graphPath),
        ]);
      } catch (err) {
        // 404 only for "no scan yet"; the page shows an empty state for it
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
          return response.notFound({ body: { message: `No graph yet: ${graphPath} does not exist` } });
        }
        return response.customError({
          statusCode: 500,
          body: { message: `Could not read graph at ${graphPath}: ${(err as Error).message}` },
        });
      }
      try {
        return response.ok({
          body: JSON.parse(data),
          headers: { 'x-vulnmapper-graph-mtime': mtime.toISOString() },
        });
      } catch (err) {
        return response.customError({
          statusCode: 500,
          body: { message: `graph.json is not valid JSON: ${(err as Error).message}` },
        });
      }
    }
  );

  // The attack-paths document, read fresh from disk beside the graph (like the
  // graph route). A missing file is "not computed yet", returned as a small doc
  // with metadata.state 'absent' rather than an error, so the UI can offer a scan.
  router.get(
    { path: '/api/vulnmapper/attack-paths', validate: false },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const file = attackPathsFilePath(graphPath);
      let data: string;
      try {
        data = await fs.readFile(file, 'utf-8');
      } catch {
        return response.ok({ body: { metadata: { state: 'absent' }, targets: [], starting_points: [], per_asset: [], not_placed: [] } });
      }
      try {
        return response.ok({ body: JSON.parse(data) });
      } catch (err) {
        return response.customError({
          statusCode: 500,
          body: { message: `attack_paths.json is not valid JSON: ${(err as Error).message}` },
        });
      }
    }
  );

  // The full per-asset CVE list (vulnerabilities.json beside the graph, like
  // the attack-paths route). A missing file is "not produced yet", returned as
  // an empty doc with metadata.state 'absent' so the report shows a clean
  // "not available" state rather than an error. The report's organisation name
  // (config vulnmapper.reportOrg) is injected here; it is not part of the file.
  router.get(
    { path: '/api/vulnmapper/vulnerabilities', validate: false },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const file = vulnerabilitiesFilePath(graphPath);
      let data: string;
      try {
        data = await fs.readFile(file, 'utf-8');
      } catch {
        return response.ok({ body: { metadata: { state: 'absent' }, cves: {}, hosts: {}, org: config.reportOrg } });
      }
      try {
        return response.ok({ body: { ...JSON.parse(data), org: config.reportOrg } });
      } catch (err) {
        return response.customError({
          statusCode: 500,
          body: { message: `vulnerabilities.json is not valid JSON: ${(err as Error).message}` },
        });
      }
    }
  );

  // Mark, re-rate or unmark one critical asset (targets.json beside the graph),
  // then rescore: importance is an OVSS input, so graph.json and
  // vulnerabilities.json are rescored and attack_paths.json recomputed, from
  // cached threat data only. importance null unmarks. Under the scan lock:
  // 409 while a scan or another update runs.
  // No credential is passed; marking needs no network scan, so this is quick.
  router.post(
    {
      path: '/api/vulnmapper/targets',
      validate: {
        body: schema.object({
          id: schema.string({ minLength: 1, maxLength: 512 }),
          importance: schema.nullable(
            schema.oneOf([schema.literal('high'), schema.literal('moderate'), schema.literal('low')])
          ),
        }),
      },
    },
    async (context, request, response) => {
      const { backendDir, graphPath, pythonBin } = config;
      if (!backendDir) return response.customError(notConfigured('backendDir'));
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const file = targetsFilePath(graphPath);
      const result = await updateTarget(
        {
          runExclusive,
          read: async () => {
            try {
              return JSON.parse(await fs.readFile(file, 'utf-8'));
            } catch {
              return {}; // no targets file yet: start from nothing
            }
          },
          write: (next) => writeFileAtomic(file, JSON.stringify(next, null, 2)),
          recompute: () =>
            recomputeAttackPaths({
              pythonBin,
              backendDir,
              graphPath,
              livenessFile: config.liveness.enabled ? livenessPath(config) : null,
              rescore: true,
              logger,
            }),
        },
        request.body.id,
        request.body.importance
      );
      if (result.status !== 200) {
        return response.customError({ statusCode: result.status, body: { message: result.message } });
      }
      return response.ok({ body: { targets: result.targets } });
    }
  );

  // Where the owner placed hosts by hand (placements.json beside the graph).
  // A change is a file write: the next scan applies it.
  const placementsError = (e: Error) => ({ statusCode: 500, body: { message: `placements.json: ${e.message}` } });
  router.get({ path: '/api/vulnmapper/placements', validate: false }, async (context, request, response) => {
    if (!config.graphPath) return response.customError(notConfigured('graphPath'));
    try {
      return response.ok({ body: await readPlacements(config.graphPath) });
    } catch (e) {
      return response.customError(placementsError(e as Error));
    }
  });

  router.post(
    {
      path: '/api/vulnmapper/placements',
      validate: {
        body: schema.object({
          id: schema.string({ minLength: 1, maxLength: 512 }),
          through: schema.nullable(schema.string({ minLength: 1, maxLength: 512 })), // null clears it
        }),
      },
    },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const { id, through } = request.body;
      try {
        // clearing needs no graph: the host may be gone from it
        const graph = through === null ? null : JSON.parse(await fs.readFile(graphPath, 'utf-8'));
        const refusal = through === null ? null : placementRefusal(graph, id, through);
        if (refusal) return response.badRequest({ body: { message: refusal } });
        return response.ok({ body: await savePlacement(graphPath, graph, id, through) });
      } catch (e) {
        return response.customError(placementsError(e as Error));
      }
    }
  );

  // The shared recommendations tracker (recommendations.json beside the graph).
  // GET returns the file ({ statuses: {} } when absent). Read fresh from disk,
  // like the other routes.
  router.get(
    { path: '/api/vulnmapper/recommendations', validate: false },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      let data: string | null = null;
      try {
        data = await fs.readFile(recommendationsFilePath(graphPath), 'utf-8');
      } catch {
        // no tracker yet: an empty one
      }
      return response.ok({ body: readRecommendations(data) });
    }
  );

  // Set one item's status, then atomically rewrite the tracker. This writes a
  // local file only: it never scans, spawns a process, or puts anything in argv.
  router.post(
    {
      path: '/api/vulnmapper/recommendations/status',
      validate: {
        body: schema.object({
          key: schema.string({ minLength: 1, maxLength: 512 }),
          status: schema.oneOf([
            schema.literal('open'),
            schema.literal('in_progress'),
            schema.literal('done'),
            schema.literal('accepted_risk'),
          ]),
          // what the item covered when set, so a later scan that finds more reopens it
          affected: schema.maybe(schema.arrayOf(schema.string({ maxLength: 512 }), { maxSize: 100000 })),
          findings: schema.maybe(schema.number({ min: 0 })),
        }),
      },
    },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const file = recommendationsFilePath(graphPath);
      // read, change and write under the file's lock, so two requests at once
      // (two analysts, a double click) both land
      try {
        const next = await withFileLock(file, async () => {
          let data: string | null = null;
          try {
            data = await fs.readFile(file, 'utf-8');
          } catch {
            // no tracker yet: start empty
          }
          const updated = applyRecommendationStatus(readRecommendations(data), request.body.key, request.body.status, {
            affected: request.body.affected,
            findings: request.body.findings,
          });
          await writeFileAtomic(file, JSON.stringify(updated, null, 2));
          return updated;
        });
        return response.ok({ body: next });
      } catch (e) {
        return response.customError({
          statusCode: 500,
          body: { message: `could not save recommendations: ${(e as Error).message}` },
        });
      }
    }
  );

  // Whether nmap is there for the service scan. The plugin never installs it:
  // it runs as the dashboard user, and the page tells an admin what to run.
  router.get(
    {
      path: '/api/vulnmapper/nmap',
      validate: { query: schema.object({ refresh: schema.boolean({ defaultValue: false }) }) },
    },
    async (context, request, response) => response.ok({ body: await nmapStatus(request.query.refresh) })
  );

  router.post(
    {
      path: '/api/vulnmapper/scan',
      validate: {
        body: schema.nullable(
          schema.object({
            community: schema.maybe(schema.string({ maxLength: 256 })),
            checkDefaultCommunities: schema.maybe(schema.boolean()),
            checkManagementPorts: schema.maybe(schema.boolean()),
            probeUnmanagedSnmp: schema.maybe(schema.boolean()),
            nmapUnmanaged: schema.maybe(schema.boolean()),
            replaceEmpty: schema.maybe(schema.boolean()),
            freshServiceScan: schema.maybe(schema.boolean()),
            skipWifiClients: schema.maybe(schema.boolean()),
            // stop a running automatic or scheduled scan first (never a manual one)
            preempt: schema.maybe(schema.boolean()),
          })
        ),
      },
    },
    async (context, request, response) => {
      const { backendDir, graphPath, pythonBin } = config;
      if (!backendDir) return response.customError(notConfigured('backendDir'));
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      // the form's choices; the configured default for any it does not send
      const checks = {
        checkDefaultCommunities: request.body?.checkDefaultCommunities ?? config.checkDefaultCommunities,
        checkManagementPorts: request.body?.checkManagementPorts ?? config.checkManagementPorts,
        probeUnmanagedSnmp: request.body?.probeUnmanagedSnmp ?? config.probeUnmanagedSnmp,
        nmapUnmanaged: request.body?.nmapUnmanaged ?? config.nmapUnmanaged,
      };
      // the page disables the switch without nmap; this covers a request made around it
      if (checks.nmapUnmanaged && !(await nmapStatus()).available) {
        return response.badRequest({
          body: {
            message:
              'nmap is not installed on the Wazuh server, so the service scan of unmanaged hosts cannot run. ' +
              'Ask an admin to run: sudo apt install nmap (or dnf install nmap), or turn the option off.',
          },
        });
      }
      if (request.body?.preempt) await stopBackgroundScan();
      const started = startScan({
        deviceCves: config.deviceCves,
        checks,
        pythonBin,
        backendDir,
        graphPath,
        community: request.body?.community || undefined,
        seeds: config.seeds,
        timeoutSeconds: config.scanTimeoutSeconds,
        replaceEmpty: request.body?.replaceEmpty ?? false,
        freshServiceScan: request.body?.freshServiceScan ?? false,
        skipWifiClients: request.body?.skipWifiClients ?? false,
        livenessFile: config.liveness.enabled ? livenessPath(config) : null,
        logger,
      });
      if (!started) {
        return response.customError({
          statusCode: 409,
          body: { message: 'a scan is already running' },
        });
      }
      return response.accepted({ body: scanBody() });
    }
  );

  // Reset scan data: under the scan lock, so nothing writes the files meanwhile.
  router.post(
    { path: '/api/vulnmapper/reset', validate: { body: resetBody } },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      const { history, backup } = request.body;
      let result: ResetResponse | undefined;
      const refused = resetRefusal(getScan(), false);
      const run = refused
        ? null
        : runExclusive(async () => {
            result = await resetScanData({ graphPath, livenessFile: livenessPath(config), history, backup });
            forgetScan();
          });
      if (!run) return response.conflict({ body: { message: refused ?? resetRefusal(getScan(), true)! } });
      try {
        await run;
      } catch (e) {
        logger.warn(`scan data not reset: ${(e as Error).message}`);
        return response.customError({ statusCode: 500, body: { message: `Could not reset the scan data: ${(e as Error).message}` } });
      }
      const by = userName(auth, request);
      logger.info(`scan data reset (history: ${history ? 'yes' : 'no'}, backup: ${result!.backup ?? 'none'})${by ? ` by ${by}` : ''}`);
      return response.ok({ body: result! });
    }
  );

  // Scheduled scans: the choice, the next due time and the last scheduled run.
  // Needs backendDir and graphPath (schedule.json lives beside the graph).
  router.get(
    { path: '/api/vulnmapper/schedule', validate: false },
    async (context, request, response) => {
      if (!scheduler) return response.customError(notConfigured(config.backendDir ? 'graphPath' : 'backendDir'));
      return response.ok({ body: scheduler.get() });
    }
  );

  router.post(
    {
      path: '/api/vulnmapper/schedule',
      validate: {
        body: scheduleBody,
      },
    },
    async (context, request, response) => {
      if (!scheduler) return response.customError(notConfigured(config.backendDir ? 'graphPath' : 'backendDir'));
      await scheduler.set(request.body);
      return response.ok({ body: scheduler.get() });
    }
  );

  // The scan history's index (newest first; [] before the first archived scan).
  router.get(
    { path: '/api/vulnmapper/history', validate: false },
    async (context, request, response) => {
      if (!config.graphPath) return response.customError(notConfigured('graphPath'));
      return response.ok({ body: await readIndex(historyDir(config.graphPath)) });
    }
  );

  // One archived scan's files and the previous scan's, for "what changed".
  // The id must match the id format and be in the index (readChanges), so it
  // can never name another path.
  router.get(
    {
      path: '/api/vulnmapper/history/{id}/changes',
      validate: { params: historyParams },
    },
    async (context, request, response) => {
      if (!config.graphPath) return response.customError(notConfigured('graphPath'));
      try {
        const body = await readChanges(config.graphPath, request.params.id);
        if (!body) return response.notFound({ body: { message: 'no such scan in the history' } });
        return response.ok({ body });
      } catch (e) {
        return response.customError({
          statusCode: 500,
          body: { message: `could not read the archived scan: ${(e as Error).message}` },
        });
      }
    }
  );

  router.get(
    { path: '/api/vulnmapper/scan/status', validate: false },
    async (context, request, response) => response.ok({ body: scanBody() })
  );

  // Each served file's modified time, polled by the browser (FileWatcher) to
  // re-read what a scan, rescore or recompute elsewhere rewrote.
  router.get(
    { path: '/api/vulnmapper/files', validate: false },
    async (context, request, response) => {
      const { graphPath } = config;
      if (!graphPath) return response.customError(notConfigured('graphPath'));
      return response.ok({ body: await fileTimes(graphPath) });
    }
  );

  // Liveness state for the UI: { enabled, intervalSeconds, checkedAt, nodes,
  // graphMtime }. Disabled, or no pass saved yet: checkedAt null and no nodes.
  // Read fresh from disk, like the graph; an unreadable file reads as "no pass
  // yet". graphMtime is the graph file's modified time (null if there is no
  // file), so the UI can reload the graph after an automatic scan.
  router.get(
    { path: '/api/vulnmapper/liveness', validate: false },
    async (context, request, response) => {
      const { enabled, intervalSeconds } = config.liveness;
      const body: LivenessResponse = { enabled, intervalSeconds, checkedAt: null, nodes: {}, graphMtime: null };
      if (config.graphPath) {
        try {
          body.graphMtime = (await fs.stat(config.graphPath)).mtime.toISOString();
        } catch {
          // no graph yet
        }
      }
      const file = livenessPath(config);
      if (!enabled || !file) return response.ok({ body });
      try {
        const doc = JSON.parse(await fs.readFile(file, 'utf8'));
        if (doc && typeof doc.nodes === 'object' && !Array.isArray(doc.nodes)) {
          body.checkedAt = typeof doc.checked_at === 'string' ? doc.checked_at : null;
          body.nodes = doc.nodes;
        }
      } catch {
        // no pass yet
      }
      return response.ok({ body });
    }
  );

  // The NVD API key saved beside the graph (nvd-key, mode 600). No route ever
  // returns the key: GET says only where the key in use comes from.
  const nvdKeyBody = schema.object({ key: schema.string({ maxLength: 64 }) });
  const badKey = 'An NVD API key is a UUID: 36 characters, e.g. 01234567-89ab-cdef-0123-456789abcdef.';

  router.get({ path: '/api/vulnmapper/settings/nvd-key', validate: false }, async (context, request, response) => {
    if (!config.graphPath) return response.customError(notConfigured('graphPath'));
    return response.ok({ body: nvdKeyStatus(config.graphPath) });
  });

  router.post(
    { path: '/api/vulnmapper/settings/nvd-key', validate: { body: nvdKeyBody } },
    async (context, request, response) => {
      if (!config.graphPath) return response.customError(notConfigured('graphPath'));
      if (!(await saveNvdKey(config.graphPath, request.body.key))) return response.badRequest({ body: { message: badKey } });
      logger.info('NVD API key saved');
      return response.ok({ body: nvdKeyStatus(config.graphPath) });
    }
  );

  router.delete({ path: '/api/vulnmapper/settings/nvd-key', validate: false }, async (context, request, response) => {
    if (!config.graphPath) return response.customError(notConfigured('graphPath'));
    await removeNvdKey(config.graphPath);
    logger.info('NVD API key removed');
    return response.ok({ body: nvdKeyStatus(config.graphPath) });
  });

  // One real NVD request with the given key, else the one a scan would use.
  router.post(
    { path: '/api/vulnmapper/settings/nvd-key/test', validate: { body: schema.nullable(schema.object({ key: schema.maybe(schema.string({ maxLength: 64 })) })) } },
    async (context, request, response) => {
      if (!config.graphPath) return response.customError(notConfigured('graphPath'));
      const given = request.body?.key?.trim();
      if (given && !NVD_KEY_SHAPE.test(given)) return response.badRequest({ body: { message: badKey } });
      const key = given || withNvdKey(config.graphPath).NVD_API_KEY?.trim();
      if (!key) return response.badRequest({ body: { message: 'No NVD API key to test.' } });
      return response.ok({ body: { result: await testNvdKey(key, nvdTestUrl) } });
    }
  );
}
