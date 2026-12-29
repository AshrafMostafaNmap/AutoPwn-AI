import { useCallback, useEffect, useRef, useState } from "react";

import { problemText } from "../api/problem";

type Loader<T> = (after: string | null, signal: AbortSignal) => Promise<{
  data?: { items: T[]; next?: string | null };
  error?: unknown;
}>;

interface CursorList<T> {
  source: Loader<T>;
  items: T[] | null;
  next: string | null;
  error: string;
  loading: boolean;
}

export function useCursorList<T>(source: Loader<T>, itemKey: keyof T, failureMessage: string) {
  const [state, setState] = useState<CursorList<T> | null>(null);
  const active = useRef<AbortController | null>(null);
  const current = state?.source === source ? state : null;
  const fetchPage = useCallback(async (after: string | null): Promise<void> => {
    if (active.current) return;
    const request = new AbortController();
    active.current = request;
    try {
      const { data, error } = await source(after, request.signal);
      if (request.signal.aborted) return;
      if (error) throw error;
      const page = data?.items ?? [];
      const ids = new Set(page.map((row) => row[itemKey]));
      setState((prev) => ({
        source,
        items: [...(prev?.source === source ? prev.items ?? [] : []).filter((row) => !ids.has(row[itemKey])), ...page],
        next: data?.next ?? null,
        error: "",
        loading: false,
      }));
    } catch (error) {
      if (!request.signal.aborted) {
        setState((prev) => ({
          source, items: prev?.source === source ? prev.items : null,
          next: after, error: problemText(error, failureMessage), loading: false,
        }));
      }
    } finally {
      if (active.current === request) active.current = null;
    }
  }, [failureMessage, itemKey, source]);

  useEffect(() => {
    void fetchPage(null);
    return () => { active.current?.abort(); active.current = null; };
  }, [fetchPage]);

  const loadNext = (): void => {
    if (!current || active.current) return;
    setState({ ...current, error: "", loading: true });
    void fetchPage(current.next);
  };

  const updateItems = useCallback((update: (items: T[]) => T[]) => {
    setState((prev) => {
      if (!prev) return { source, items: update([]), next: null, error: "", loading: false };
      if (prev.source !== source) return prev;
      return { ...prev, items: update(prev.items ?? []) };
    });
  }, [source]);

  return { items: current?.items ?? null, next: current?.next ?? null, error: current?.error ?? "",
    loading: current?.loading ?? false, loadNext, updateItems };
}
