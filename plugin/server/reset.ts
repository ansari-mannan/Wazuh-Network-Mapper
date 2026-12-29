// Reset scan data (Scan settings, Danger zone): move what the scans produced
// out of the way, into a backup folder beside the graph, or delete it. What the
// owner set up (protected assets, schedule, NVD key) and the caches stay.
import { promises as fs } from 'fs';
import path from 'path';
import { schema } from '@osd/config-schema';
import { ResetResponse, ScanState } from '../common';
import { withFileLock } from './fsutil';
import { historyDir, historyId } from './history';
import { recommendationsFilePath } from './recommendations';
import { attackPathsFilePath, vulnerabilitiesFilePath } from './targets';

export const BACKUPS_KEEP = 3;
const BACKUP_NAME = /^reset-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z$/;

// POST /api/vulnmapper/reset's body: refused unless RESET was typed.
export const resetBody = schema.object({
  confirm: schema.literal('RESET'),
  history: schema.boolean({ defaultValue: false }),
  backup: schema.boolean({ defaultValue: true }),
});

/** Why a reset cannot run now, or null. `locked`: another task holds the scan lock. */
export function resetRefusal(scan: ScanState, locked: boolean): string | null {
  if (scan.status === 'running') return 'A scan is running. Reset when it has finished.';
  if (scan.refining) return 'CVE records from the last scan are still arriving. Reset when the scores have settled.';
  if (locked) return 'The attack paths or scores are being recomputed. Try again in a moment.';
  return null;
}

export function backupsDir(graphPath: string): string {
  return path.join(path.dirname(path.resolve(graphPath)), 'backups');
}

/** Rename, or copy and delete when liveness.path is on another filesystem; false if there is nothing there. */
async function move(from: string, to: string): Promise<boolean> {
  try {
    await fs.rename(from, to);
  } catch (e) {
    const { code } = e as NodeJS.ErrnoException;
    if (code === 'ENOENT') return false;
    if (code !== 'EXDEV') throw e;
    await fs.copyFile(from, to);
    await fs.unlink(from);
  }
  return true;
}

async function prune(dir: string): Promise<void> {
  const names = (await fs.readdir(dir)).filter((n) => BACKUP_NAME.test(n)).sort().reverse();
  for (const old of names.slice(BACKUPS_KEEP)) await fs.rm(path.join(dir, old), { recursive: true, force: true });
}

/**
 * Move the scan files into a new folder under backups/, then, without `backup`,
 * delete that folder. All or nothing: when a file cannot be moved, those moved
 * before it are put back and this rejects. The graph goes first, so a liveness
 * pass in progress sees it gone and saves nothing (liveness.ts). Call it under
 * runExclusive.
 */
export async function resetScanData({
  graphPath,
  livenessFile,
  history,
  backup,
  now = new Date(),
}: {
  graphPath: string;
  livenessFile: string | null;
  history: boolean;
  backup: boolean;
  now?: Date;
}): Promise<ResetResponse> {
  const files = [
    graphPath,
    vulnerabilitiesFilePath(graphPath),
    attackPathsFilePath(graphPath),
    ...(livenessFile ? [livenessFile] : []),
    recommendationsFilePath(graphPath),
    ...(history ? [historyDir(graphPath)] : []),
  ];
  const parent = backupsDir(graphPath);
  const folder = path.join(parent, `reset-${historyId(now)}`);
  await fs.mkdir(folder, { recursive: true });
  const moved: string[] = [];
  const target = (file: string) => path.join(folder, path.basename(file));
  try {
    for (const file of files) {
      // the lock the tracker and a liveness pass write their file under
      if (await withFileLock(file, () => move(file, target(file)))) moved.push(file);
    }
  } catch (e) {
    for (const file of moved.reverse()) await move(target(file), file);
    await fs.rmdir(folder).catch(() => undefined);
    throw e;
  }
  const keep = backup && moved.length > 0;
  if (!keep) await fs.rm(folder, { recursive: true, force: true });
  await prune(parent).catch(() => undefined); // the reset is done; the next one tries again
  await fs.rmdir(parent).catch(() => undefined); // only when it is empty
  return { removed: moved.map((f) => path.basename(f)), backup: keep ? folder : null };
}
