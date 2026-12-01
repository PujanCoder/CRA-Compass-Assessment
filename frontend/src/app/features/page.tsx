import { MarketingShell } from "@/components/marketing";

const SECTIONS = [
  {
    title: "SBOM intelligence engine",
    points: [
      "CycloneDX JSON and XML, SPDX JSON and tag-value",
      "Component, purl, licence, hash and dependency-edge extraction",
      "Duplicate detection within and across documents",
      "Archive, executable, oversized and XXE uploads rejected",
    ],
  },
  {
    title: "SBOM generation",
    points: [
      "Syft for directories, files and container images",
      "cdxgen for development ecosystems",
      "Subprocess isolation, timeouts and workspace path restrictions",
      "Tool availability is reported, never assumed",
    ],
  },
  {
    title: "Vulnerability intelligence",
    points: [
      "OSV, NVD, CISA KEV and FIRST EPSS adapters",
      "Retries, per-source rate limiting and response validation",
      "Local cache with explicit staleness reporting",
      "Ecosystem-aware version comparison, not string matching",
    ],
  },
  {
    title: "Exploitability intelligence",
    points: [
      "Confirmed affected, potentially affected, not affected, under investigation, insufficient evidence",
      "Reachability levels: dependency presence, static call path, runtime evidence, manual assessment",
      "Evidence-based confidence levels",
      "VEX statements feed back into assessments",
    ],
  },
  {
    title: "Evidence and audit",
    points: [
      "SHA-256 digest per evidence record with a verification endpoint",
      "Append-only audit trail for decisions",
      "Original object retained for SBOMs and uploaded evidence",
      "Verification detects modification after collection",
    ],
  },
  {
    title: "CRA and Article 14",
    points: [
      "Requirement catalogue with EUR-Lex references and verification dates",
      "24-hour, 72-hour and final-report clocks modelled separately",
      "Report drafts, human review, approval and submission records",
      "PDF and JSON export with explicit regulatory limitations",
    ],
  },
];

export default function FeaturesPage() {
  return (
    <MarketingShell
      title="Features"
      description="Each capability has working backend logic, database persistence and automated tests. Nothing here is a static mock-up."
    >
      <div className="grid gap-4 sm:grid-cols-2">
        {SECTIONS.map((section) => (
          <section key={section.title} className="card-surface p-5">
            <h2 className="text-sm font-semibold">{section.title}</h2>
            <ul className="mt-3 space-y-1.5">
              {section.points.map((point) => (
                <li key={point} className="flex gap-2 text-xs text-muted-foreground">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-primary" />
                  {point}
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
      <section className="card-surface p-5">
        <h2 className="text-sm font-semibold">Deliberate limitations</h2>
        <ul className="mt-3 space-y-1.5 text-xs text-muted-foreground">
          <li>No runtime reachability claim is made unless runtime evidence was collected.</li>
          <li>CSAF VEX export is validated structurally; CycloneDX VEX is validated against the official schema.</li>
          <li>The rate limiter is per process; a shared Redis limiter is a documented deployment consideration.</li>
          <li>CRA Compass never submits reports to ENISA or a CSIRT on your behalf.</li>
        </ul>
      </section>
    </MarketingShell>
  );
}
