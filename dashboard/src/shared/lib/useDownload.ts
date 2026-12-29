// Blob download helper with a 1500ms delayed revokeObjectURL so slow browsers finish reading it.

import { useCallback } from "react";

export const DOWNLOAD_REVOKE_DELAY_MS = 1500;

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  globalThis.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, DOWNLOAD_REVOKE_DELAY_MS);
}

export function useDownload(): (blob: Blob, filename: string) => void {
  return useCallback((blob: Blob, filename: string) => {
    downloadBlob(blob, filename);
  }, []);
}
