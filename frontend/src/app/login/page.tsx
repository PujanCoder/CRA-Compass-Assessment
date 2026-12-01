"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Shield } from "lucide-react";

import { useAuth } from "@/components/auth";
import { errorMessage } from "@/lib/api";
import { Alert, Button, Field, Input } from "@/components/ui/primitives";

const schema = z.object({
  email: z.string().email("Enter a valid email address"),
  password: z.string().min(1, "Password is required"),
});

type FormValues = z.infer<typeof schema>;

export default function LoginPage() {
  const { login, isAuthenticated, isLoading } = useAuth();
  const router = useRouter();
  const [serverError, setServerError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!isLoading && isAuthenticated) router.replace("/dashboard");
  }, [isAuthenticated, isLoading, router]);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<FormValues>({ resolver: zodResolver(schema), defaultValues: { email: "", password: "" } });

  const onSubmit = async (values: FormValues) => {
    setServerError(null);
    try {
      await login(values.email, values.password);
    } catch (error) {
      setServerError(errorMessage(error));
    }
  };

  return (
    <div className="flex min-h-screen">
      <div className="hidden w-1/2 flex-col justify-between border-r bg-sidebar p-10 text-sidebar-foreground lg:flex">
        <Link href="/" className="flex items-center gap-2.5">
          <span className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-slate-950">
            <Shield className="h-4 w-4" strokeWidth={2.5} />
          </span>
          <span className="text-sm font-semibold tracking-wide">CRA COMPASS</span>
        </Link>
        <div className="max-w-md">
          <h1 className="text-2xl font-semibold leading-snug">
            Evidence-based vulnerability intelligence for manufacturers.
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-400">
            Correlate SBOM components with public vulnerability data, record product-specific
            exploitability decisions, and keep the evidence trail needed for Cyber Resilience Act
            preparation.
          </p>
          <ul className="mt-6 space-y-2 text-xs text-slate-400">
            <li>Public sources only — no paid API keys</li>
            <li>Works offline with cached intelligence</li>
            <li>Tenant isolation and append-only audit trail</li>
          </ul>
        </div>
        <p className="text-[11px] text-slate-500">
          Not legal advice. Does not certify compliance with Regulation (EU) 2024/2847.
        </p>
      </div>

      <div className="flex w-full items-center justify-center px-6 py-12 lg:w-1/2">
        <div className="w-full max-w-sm">
          <div className="mb-8 lg:hidden">
            <Link href="/" className="flex items-center gap-2.5">
              <span className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-slate-950">
                <Shield className="h-4 w-4" strokeWidth={2.5} />
              </span>
              <span className="text-sm font-semibold tracking-wide">CRA COMPASS</span>
            </Link>
          </div>
          <h2 className="text-xl font-semibold tracking-tight">Sign in</h2>
          <p className="mt-1 text-sm text-muted-foreground">Use your organisation account.</p>

          <form onSubmit={handleSubmit(onSubmit)} className="mt-6 space-y-4" noValidate>
            {serverError ? <Alert tone="danger">{serverError}</Alert> : null}
            <Field label="Email" htmlFor="email" error={errors.email?.message}>
              <Input id="email" type="email" autoComplete="email" placeholder="you@company.com" {...register("email")} />
            </Field>
            <Field label="Password" htmlFor="password" error={errors.password?.message}>
              <Input id="password" type="password" autoComplete="current-password" {...register("password")} />
            </Field>
            <Button type="submit" className="w-full" loading={isSubmitting}>
              Sign in
            </Button>
          </form>

          <p className="mt-6 text-center text-xs text-muted-foreground">
            No account yet?{" "}
            <Link href="/register" className="font-medium text-primary hover:underline">
              Create an organisation
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
