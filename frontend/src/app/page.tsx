import Link from "next/link";
import {
  ArrowRight,
  Boxes,
  Bug,
  CheckCircle2,
  FileSearch,
  Fingerprint,
  Layers,
  ScrollText,
  Shield,
  ShieldAlert,
  Workflow,
} from "lucide-react";

const FEATURES = [
  {
    icon: Layers,
    title: "SBOM intelligence",
    body: "Ingest CycloneDX JSON/XML and SPDX JSON/tag-value. Components, purls, licences, hashes and dependency edges are normalised and deduplicated.",
  },
  {
    icon: Bug,
    title: "Vulnerability correlation",
    body: "OSV, NVD, CISA KEV and FIRST EPSS adapters with caching, retries and offline replay. Provenance is kept for every record.",
  },
  {
    icon: Fingerprint,
    title: "Exploitability assessments",
    body: "Presence, version range, fix availability, reachability level and VEX are combined into a reviewable assessment with confidence.",
  },
  {
    icon: ScrollText,
    title: "CRA evidence mapping",
    body: "Article 13, Article 14 and Annex I requirements mapped to product evidence, each with an official EUR-Lex reference.",
  },
  {
    icon: ShieldAlert,
    title: "Article 14 workflow",
    body: "Early warning, 72-hour notification and final report tracked as separate clocks, with human review before export.",
  },
  {
    icon: FileSearch,
    title: "Traceable evidence vault",
    body: "Every finding links to evidence with a SHA-256 digest and a verification endpoint that detects later modification.",
  },
];

const STEPS = [
  { title: "Register your product", body: "Capture manufacturer, version and deployment context." },
  { title: "Attach an SBOM", body: "Upload CycloneDX/SPDX or generate one with Syft or cdxgen." },
  { title: "Correlate intelligence", body: "Query public sources and normalise, dedupe and enrich findings." },
  { title: "Assess exploitability", body: "Evidence-based status, confidence and review, not a raw scanner list." },
  { title: "Prepare regulatory evidence", body: "Map to CRA requirements and draft Article 14 reports." },
];

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-background">
      <header className="sticky top-0 z-30 border-b bg-background/80 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4">
          <Link href="/" className="flex items-center gap-2.5">
            <span className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-slate-950">
              <Shield className="h-4 w-4" strokeWidth={2.5} />
            </span>
            <span className="text-sm font-semibold tracking-wide">CRA COMPASS</span>
          </Link>
          <nav className="hidden items-center gap-6 text-sm text-muted-foreground md:flex">
            <Link href="/features" className="hover:text-foreground">Features</Link>
            <Link href="/pricing" className="hover:text-foreground">Pricing</Link>
            <Link href="/docs" className="hover:text-foreground">Documentation</Link>
          </nav>
          <div className="flex items-center gap-2">
            <Link
              href="/login"
              className="rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:text-foreground"
            >
              Sign in
            </Link>
            <Link
              href="/register"
              className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90"
            >
              Start locally
            </Link>
          </div>
        </div>
      </header>

      <section className="relative overflow-hidden border-b">
        <div className="absolute inset-0 grid-backdrop opacity-40" aria-hidden />
        <div className="relative mx-auto max-w-6xl px-4 py-20 sm:py-28">
          <div className="inline-flex items-center gap-2 rounded-full border bg-card px-3 py-1 text-[11px] text-muted-foreground">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            Local-first · no paid API · works offline with cached intelligence
          </div>
          <h1 className="mt-6 max-w-4xl text-4xl font-semibold leading-[1.1] tracking-tight sm:text-6xl">
            Product security intelligence and{" "}
            <span className="bg-gradient-to-r from-sky-400 to-blue-500 bg-clip-text text-transparent">
              regulatory evidence
            </span>{" "}
            for the EU Cyber Resilience Act.
          </h1>
          <p className="mt-6 max-w-2xl text-base leading-relaxed text-muted-foreground sm:text-lg">
            CRA Compass turns SBOMs and public vulnerability data into product-specific exploitability
            decisions, traceable evidence and Article 14 reporting material — without pretending a scanner
            finding is an exploitable vulnerability.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <Link
              href="/register"
              className="inline-flex items-center gap-2 rounded-md bg-primary px-5 py-2.5 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90"
            >
              Create an organisation <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/docs"
              className="inline-flex items-center gap-2 rounded-md border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-muted"
            >
              Read the documentation
            </Link>
          </div>

          <div className="mt-14 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {[
              { label: "Sources", value: "OSV · NVD · KEV · EPSS" },
              { label: "SBOM formats", value: "CycloneDX · SPDX" },
              { label: "Assessment states", value: "5 evidence-based states" },
              { label: "Reports", value: "Article 14 · PDF & JSON" },
            ].map((item) => (
              <div key={item.label} className="rounded-lg border bg-card/60 px-4 py-3">
                <p className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">{item.label}</p>
                <p className="mt-1 text-sm font-medium">{item.value}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 py-20">
        <div className="max-w-2xl">
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">Capabilities</p>
          <h2 className="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">
            Built around evidence, not assumptions
          </h2>
          <p className="mt-3 text-sm text-muted-foreground">
            Every decision records what supports it: which source, which version range, which VEX statement,
            which human review. Unknown reachability is never silently treated as safe.
          </p>
        </div>
        <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((feature) => {
            const Icon = feature.icon;
            return (
              <div key={feature.title} className="card-surface p-5">
                <span className="grid h-9 w-9 place-items-center rounded-md bg-primary/10 text-primary">
                  <Icon className="h-4 w-4" />
                </span>
                <h3 className="mt-3 text-sm font-semibold">{feature.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{feature.body}</p>
              </div>
            );
          })}
        </div>
      </section>

      <section className="border-y bg-muted/30">
        <div className="mx-auto max-w-6xl px-4 py-20">
          <div className="grid gap-10 lg:grid-cols-[1fr_1.2fr]">
            <div>
              <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">Workflow</p>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight">From SBOM to Article 14 evidence</h2>
              <p className="mt-3 text-sm text-muted-foreground">
                A single traceable pipeline. Deterministic rules produce the first assessment; analysts and
                compliance officers review, add evidence and decide. AI is optional and never required.
              </p>
              <div className="mt-6 space-y-2">
                {[
                  "Tenant isolation enforced at the query and service layer",
                  "Append-only audit trail for important decisions",
                  "Integrity verification for stored evidence",
                  "Works without internet using cached intelligence",
                ].map((item) => (
                  <div key={item} className="flex items-start gap-2 text-sm">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    <span className="text-muted-foreground">{item}</span>
                  </div>
                ))}
              </div>
            </div>
            <ol className="relative space-y-3 border-l pl-6">
              {STEPS.map((step, index) => (
                <li key={step.title} className="relative">
                  <span className="absolute -left-[31px] grid h-5 w-5 place-items-center rounded-full border bg-background text-[10px] font-semibold text-primary">
                    {index + 1}
                  </span>
                  <p className="text-sm font-medium">{step.title}</p>
                  <p className="text-xs text-muted-foreground">{step.body}</p>
                </li>
              ))}
            </ol>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 py-20">
        <div className="rounded-xl border bg-gradient-to-br from-primary/10 via-card to-card p-8 sm:p-12">
          <div className="flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
            <div className="max-w-2xl">
              <h2 className="text-2xl font-semibold tracking-tight">Run it on your own machine</h2>
              <p className="mt-2 text-sm text-muted-foreground">
                SQLite for development, PostgreSQL for production. Local filesystem or S3-compatible storage.
                No API keys, no subscriptions, no vendor lock-in.
              </p>
            </div>
            <Link
              href="/register"
              className="inline-flex shrink-0 items-center gap-2 rounded-md bg-primary px-5 py-2.5 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90"
            >
              Get started <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        </div>
      </section>

      <footer className="border-t">
        <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-10 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Workflow className="h-4 w-4" />
            <span>CRA Compass — product security intelligence and regulatory evidence platform</span>
          </div>
          <p className="max-w-xl">
            Not legal advice. CRA Compass does not certify compliance, does not determine reportability and does
            not submit reports to ENISA or a CSIRT.
          </p>
        </div>
      </footer>
    </div>
  );
}
