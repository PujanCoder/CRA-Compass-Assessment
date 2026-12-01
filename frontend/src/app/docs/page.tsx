import Link from "next/link";
import { MarketingShell } from "@/components/marketing";

const SECTIONS = [
  {
    title: "Installation",
    body: [
      "Backend: Python 3.11+ with a virtual environment; `pip install -r requirements.txt`.",
      "Frontend: Node.js 20+; `npm install && npm run dev`.",
      "Database: SQLite by default; set DATABASE_URL to PostgreSQL for production.",
      "Migrations: `alembic upgrade head`.",
    ],
  },
  {
    title: "Configuration",
    body: [
      "Copy `.env.example` to `.env` and set SECRET_KEY.",
      "OFFLINE_MODE=true replays cached intelligence and never calls a source.",
      "EMAIL_ENABLED stays false unless an SMTP server is configured.",
      "OLLAMA_ENABLED is optional; no core feature depends on it.",
    ],
  },
  {
    title: "Vulnerability sources",
    body: [
      "OSV is queried per component with a purl (version stripped) and version.",
      "KEV is downloaded as the public CISA JSON catalogue and cached for 24 hours.",
      "EPSS is queried per CVE and cached; NVD enriches CVSS when OSV lacks a score.",
      "Every response is cached with a payload hash and fetch timestamp.",
    ],
  },
  {
    title: "Exploitability methodology",
    body: [
      "Presence and version-range evidence decide affected versus not affected.",
      "A source-asserted match is never downgraded to not affected because a local parser failed.",
      "Reachability starts at dependency presence; static and runtime evidence are recorded explicitly.",
      "VEX not-affected statements require a CycloneDX justification code.",
    ],
  },
  {
    title: "Regulatory limitations",
    body: [
      "Requirement references point to Regulation (EU) 2024/2847 on EUR-Lex with a verification date.",
      "Article 14 deadlines: 24 hours, 72 hours, then 14 days after a corrective measure (vulnerability) or one month after the 72-hour notification (severe incident).",
      "CRA Compass prepares drafts; the manufacturer decides reportability and submits.",
      "The platform never claims legal certification.",
    ],
  },
];

export default function DocsPage() {
  return (
    <MarketingShell
      title="Documentation"
      description="Operational notes for running CRA Compass. The repository contains the full README, ARCHITECTURE, SECURITY, API and DATABASE_SCHEMA documents."
    >
      <div className="space-y-4">
        {SECTIONS.map((section) => (
          <section key={section.title} className="card-surface p-5">
            <h2 className="text-sm font-semibold">{section.title}</h2>
            <ul className="mt-3 space-y-1.5">
              {section.body.map((line) => (
                <li key={line} className="flex gap-2 text-xs leading-relaxed text-muted-foreground">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-primary" />
                  {line}
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      <div className="card-surface p-5">
        <h2 className="text-sm font-semibold">Local URLs</h2>
        <p className="mt-2 text-xs text-muted-foreground">
          Frontend: <span className="font-mono">http://localhost:3000</span> · API:{" "}
          <span className="font-mono">http://localhost:8000/api/v1</span> · OpenAPI:{" "}
          <span className="font-mono">http://localhost:8000/api/docs</span>
        </p>
        <Link href="/register" className="mt-4 inline-block text-sm font-medium text-primary hover:underline">
          Create your first organisation →
        </Link>
      </div>
    </MarketingShell>
  );
}
