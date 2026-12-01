import Link from "next/link";
import { MarketingShell } from "@/components/marketing";

const TIERS = [
  {
    name: "Community / self-hosted",
    price: "€0",
    tagline: "The complete platform, running on your infrastructure.",
    features: [
      "Unlimited products, SBOMs and assessments",
      "Public vulnerability sources (OSV, NVD, KEV, EPSS)",
      "Article 14 workflow and PDF/JSON exports",
      "Local AI optional; never required",
      "Community support through the repository",
    ],
    cta: "Start locally",
    href: "/register",
    highlight: true,
  },
  {
    name: "Team",
    price: "Contact",
    tagline: "For organisations that need operational support.",
    features: [
      "Everything in Community",
      "Deployment assistance and upgrade guidance",
      "Regulatory mapping review sessions",
      "Priority defect handling",
    ],
    cta: "Talk to us",
    href: "/docs",
    highlight: false,
  },
  {
    name: "Enterprise",
    price: "Contact",
    tagline: "For regulated manufacturers with audit obligations.",
    features: [
      "Everything in Team",
      "PostgreSQL and S3-compatible deployment patterns",
      "SSO and advanced identity integration (roadmap)",
      "Evidence retention and export assistance",
    ],
    cta: "Talk to us",
    href: "/docs",
    highlight: false,
  },
];

export default function PricingPage() {
  return (
    <MarketingShell
      title="Pricing"
      description="CRA Compass runs without any paid API. The self-hosted platform is free to use; paid tiers cover support and deployment assistance, not access to your own data."
    >
      <div className="grid gap-4 lg:grid-cols-3">
        {TIERS.map((tier) => (
          <section
            key={tier.name}
            className={`card-surface flex flex-col p-5 ${tier.highlight ? "ring-1 ring-primary/40" : ""}`}
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">{tier.name}</h2>
              {tier.highlight ? (
                <span className="rounded-full bg-primary/10 px-2 py-0.5 text-[10px] font-semibold text-primary">
                  Self-hosted
                </span>
              ) : null}
            </div>
            <p className="mt-3 text-2xl font-semibold tracking-tight">{tier.price}</p>
            <p className="mt-1 text-xs text-muted-foreground">{tier.tagline}</p>
            <ul className="mt-4 flex-1 space-y-1.5">
              {tier.features.map((feature) => (
                <li key={feature} className="flex gap-2 text-xs text-muted-foreground">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-primary" />
                  {feature}
                </li>
              ))}
            </ul>
            <Link
              href={tier.href}
              className="mt-5 rounded-md border px-4 py-2 text-center text-sm font-medium transition-colors hover:bg-muted"
            >
              {tier.cta}
            </Link>
          </section>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">
        No credit card is required for the self-hosted tier. Pricing for support tiers is quoted per
        organisation and is not part of the application runtime.
      </p>
    </MarketingShell>
  );
}
