// The UI separates things with commas, "and" or separate elements, never with
// a middle dot. Every string it shows is in these sources (there is no locale
// file), so they are checked whole, in any way the character can be written.
import { readdirSync, readFileSync, statSync } from 'fs';
import path from 'path';

const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const file = path.join(dir, name);
    if (statSync(file).isDirectory()) return files(file);
    return /\.(tsx?|scss|snap)$/.test(name) && !name.startsWith('noMiddleDot') ? [file] : [];
  });

it('no middle dot in the plugin', () => {
  const root = path.join(__dirname, '..');
  const all = ['public', 'server', 'common'].flatMap((d) => files(path.join(root, d)));
  expect(all.length).toBeGreaterThan(100);
  const found = all.filter((f) => /\u00b7|\\u00b7|\\xb7|&middot;|&#183;|&#xb7;/i.test(readFileSync(f, 'utf-8')));
  expect(found.map((f) => path.relative(root, f))).toEqual([]);
});
