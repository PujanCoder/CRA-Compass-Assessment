"use client";

import * as React from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { Send, Sparkles } from "lucide-react";

import { api, errorMessage } from "@/lib/api";
import { Alert, Button, Textarea } from "@/components/ui/primitives";

type Answer = {
  answer: string;
  grounding: { type: string; id?: string; url?: string; canonical_id?: string; name?: string }[];
  generated_by: string;
  ai_enabled: boolean;
  disclaimer: string;
  question: string;
};

export function AssistantPanel({ productId }: { productId?: string }) {
  const [question, setQuestion] = React.useState("");
  const [result, setResult] = React.useState<Answer | null>(null);

  const capabilities = useQuery({
    queryKey: ["assistant", "capabilities"],
    queryFn: () =>
      api.get<{ ai_enabled: boolean; model: string | null; intents: string[] }>("/api/v1/assistant/capabilities"),
    staleTime: 5 * 60_000,
  });

  const ask = useMutation({
    mutationFn: (text: string) =>
      api.post<Answer>("/api/v1/assistant/ask", { question: text, product_id: productId ?? null }),
    onSuccess: (data) => setResult(data),
    onError: (error) => toast.error(errorMessage(error)),
  });

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (question.trim().length < 3) return;
    ask.mutate(question.trim());
  };

  return (
    <div className="space-y-3">
      <p className="text-xs text-muted-foreground">
        Answers are built from records in this workspace: every claim lists the record it came from.
        {capabilities.data?.ai_enabled
          ? ` A local model (${capabilities.data.model}) may rephrase the answer.`
          : " No language model is used; answers are deterministic."}
      </p>
      <form onSubmit={submit} className="space-y-2">
        <Textarea
          value={question}
          onChange={(event) => setQuestion(event.target.value)}
          rows={2}
          placeholder="Ask about a CVE, a product risk score, CRA gaps or open incidents…"
          aria-label="Question for the evidence assistant"
        />
        <div className="flex items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1">
            {(capabilities.data?.intents ?? []).slice(0, 2).map((intent) => (
              <button
                key={intent}
                type="button"
                onClick={() => setQuestion(intent)}
                className="rounded-full border px-2 py-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                {intent.length > 42 ? `${intent.slice(0, 42)}…` : intent}
              </button>
            ))}
          </div>
          <Button type="submit" size="sm" loading={ask.isPending} disabled={question.trim().length < 3}>
            <Send className="h-3.5 w-3.5" /> Ask
          </Button>
        </div>
      </form>

      {result ? (
        <div className="space-y-2 rounded-md border bg-muted/30 p-3">
          <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">
            <Sparkles className="h-3 w-3" /> {result.generated_by === "rules" ? "Deterministic answer" : result.generated_by}
          </div>
          <p className="whitespace-pre-wrap text-xs leading-relaxed">{result.answer}</p>
          {result.grounding.length > 0 ? (
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Grounding</p>
              <ul className="mt-1 space-y-0.5">
                {result.grounding.slice(0, 8).map((item, index) => (
                  <li key={`${item.type}-${index}`} className="truncate text-[11px] text-muted-foreground">
                    {item.type}
                    {item.canonical_id ? ` · ${item.canonical_id}` : ""}
                    {item.name ? ` · ${item.name}` : ""}
                    {item.id ? ` · ${item.id}` : ""}
                    {item.url ? ` · ${item.url}` : ""}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <Alert tone="info">{result.disclaimer}</Alert>
        </div>
      ) : null}
    </div>
  );
}
