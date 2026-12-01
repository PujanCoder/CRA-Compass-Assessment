import Link from "next/link";
import { Shield } from "lucide-react";

export function MarketingShell({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: React.ReactNode;
}) {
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
            <Link href="/login" className="hover:text-foreground">Sign in</Link>
          </nav>
          <Link
            href="/register"
            className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90"
          >
            Start locally
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-4xl px-4 py-14">
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">CRA Compass</p>
        <h1 className="mt-2 text-3xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-3 max-w-2xl text-sm text-muted-foreground">{description}</p>
        <div className="mt-10 space-y-6">{children}</div>
      </main>
      <footer className="border-t py-8 text-center text-[11px] text-muted-foreground">
        CRA Compass is not legal advice and does not certify compliance with Regulation (EU) 2024/2847.
      </footer>
    </div>
  );
}
