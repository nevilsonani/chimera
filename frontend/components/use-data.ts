"use client";
// Tiny data-fetching hook with loading / error / reload, plus an interval
// poller used by the live scan view. No external state library needed for a
// dashboard this size, and it keeps the loading/error contract uniform.
import { useCallback, useEffect, useRef, useState } from "react";
import { ChimeraApiError } from "@/lib/api";

export interface DataState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

export function useCallbackData<T>(fetcher: () => Promise<T>, deps: unknown[] = []): DataState<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // keep latest fetcher without retriggering on every render
  const ref = useRef(fetcher);
  ref.current = fetcher;

  const load = useCallback(async () => {
    setLoading(true); setError(null);
    try {
      setData(await ref.current());
    } catch (err) {
      setError(err instanceof ChimeraApiError ? err.message : "Failed to load");
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => { load(); }, [load]);
  return { data, loading, error, reload: load };
}

export function usePoll<T>(fetcher: () => Promise<T>, intervalMs: number, active: boolean): DataState<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const ref = useRef(fetcher);
  ref.current = fetcher;

  const load = useCallback(async () => {
    try { setData(await ref.current()); setError(null); }
    catch (err) { setError(err instanceof ChimeraApiError ? err.message : "Failed to load"); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => {
    load();
    if (!active) return;
    const t = setInterval(load, intervalMs);
    return () => clearInterval(t);
  }, [load, active, intervalMs]);

  return { data, loading, error, reload: load };
}
