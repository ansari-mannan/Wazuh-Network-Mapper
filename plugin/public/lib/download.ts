// Saving a file the browser made itself.
const REVOKE_MS = 60000;

export function downloadBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  // revoking at once can cancel the download
  window.setTimeout(() => URL.revokeObjectURL(url), REVOKE_MS);
}
