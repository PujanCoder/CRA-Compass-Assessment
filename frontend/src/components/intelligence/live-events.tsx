"use client";

import * as React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Activity, Radio } from "lucide-react";

import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/primitives";
import { EmptyState } from "@/components/ui/states";

export type SecurityEvent = {
  id: string;
  type: string;
  severity: string;
  title: string;
  message: string;
  payload: Record<string, unknown>;
  product_id: string | null;
  entity_type: string | null;
  entity_id: string | null;
  created_at: string;
};

const severityDot: Record<string, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-sky-500",
  none: "bg-slate-400",
  unknown: "bg-slate-400",
};

function timeOf(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/**
 * Live feed. The server tails the durable `security_events` table, so a
 * reconnect replays anything missed (Last-Event-ID) instead of losing it.
 */
export function LiveEventFeed({ limit = 12 }: { limit?: number }) {
  const [events, setEvents] = React.useState<SecurityEvent[]>([]);
  const [status, setStatus] = React.useState<"connecting" | "live" | "reconnecting" | "offline">("connecting");
  const [attempt, setAttempt] = React.useState(0);
  const sourceRef = React.useRef<EventSource | null>(null);
  const offline = status === "offline";

  const fallback = useQuery({
    queryKey: ["events", "fallback", attempt],
    queryFn: () => api.get<{ events: SecurityEvent[] }>("/api/v1/system/events", { limit }),
    enabled: offline,
    refetchInterval: offline ? 15_000 : false,
  });

  React.useEffect(() => {
    if (offline) return;
    const source = new EventSource("/api/v1/system/events/stream");
    sourceRef.current = source;
    source.onopen = () => setStatus("live");
    source.onerror = () => {
      source.close();
      setStatus((current) => (current === "live" ? "reconnecting" : "offline"));
      if (typeof window !== "undefined") {
        window.setTimeout(() => setAttempt((value) => value + 1), 5_000);
      }
    };
    source.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data) as SecurityEvent;
        setEvents((current) => {
          if (current.some((item) => item.id === event.id)) return current;
          return [event, ...current].slice(0, limit);
        });
        setStatus("live");
      } catch {
        /* ignore malformed frames */
      }
    };
    return () => {
      source.close();
      sourceRef.current = null;
    };
  }, [attempt, limit, offline]);

  React.useEffect(() => {
    if (fallback.data?.events) {
      setEvents([...fallback.data.events].reverse().slice(0, limit));
    }
  }, [fallback.data, limit]);

  const statusLabel = {
    connecting: "Connecting…",
    live: "Live",
    reconnecting: "Reconnecting…",
    offline: "Polling (stream unavailable)",
  }[status];

  return (
    <div>
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground">
          <Radio className={cn("h-3.5 w-3.5", status === "live" ? "text-emerald-500" : "text-muted-foreground")} />
          {statusLabel}
        </span>
        {status !== "live" ? (
          <Button
            variant="ghost"
            className="h-6 px-2 text-[11px]"
            onClick={() => {
              setStatus("connecting");
              setAttempt((value) => value + 1);
            }}
          >
            Reconnect
          </Button>
        ) : null}
      </div>

      {events.length === 0 ? (
        <EmptyState
          title="No security events yet"
          description="Events appear when a sync finds a new vulnerability, a risk snapshot changes, or remediation work is created."
          icon={<Activity className="h-5 w-5" />}
        />
      ) : (
        <ul className="max-h-80 space-y-2 overflow-y-auto pr-1">
          {events.map((event) => (
            <li key={event.id} className="rounded-md border px-3 py-2">
              <div className="flex items-start gap-2">
                <span className={cn("mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full", severityDot[event.severity] ?? "bg-slate-400")} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="truncate text-xs font-medium">{event.title}</p>
                    <span className="shrink-0 text-[10px] tabular-nums text-muted-foreground">{timeOf(event.created_at)}</span>
                  </div>
                  <p className="truncate text-[11px] text-muted-foreground">{event.message}</p>
                  {event.entity_type === "vulnerability" && event.entity_id ? (
                    <Link href={`/vulnerabilities/${event.entity_id}`} className="text-[10px] text-primary hover:underline">
                      Open finding →
                    </Link>
                  ) : event.product_id ? (
                    <Link href={`/products/${event.product_id}`} className="text-[10px] text-primary hover:underline">
                      Open product →
                    </Link>
                  ) : null}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
