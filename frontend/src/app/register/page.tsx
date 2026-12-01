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

const schema = z
  .object({
    full_name: z.string().min(2, "Enter your full name").max(200),
    email: z.string().email("Enter a valid email address"),
    organisation_name: z.string().min(2, "Enter an organisation name").max(200),
    password: z
      .string()
      .min(10, "At least 10 characters")
      .regex(/[A-Z]/, "Include an uppercase letter")
      .regex(/[a-z]/, "Include a lowercase letter")
      .regex(/\d/, "Include a digit"),
    confirm_password: z.string(),
  })
  .refine((values) => values.password === values.confirm_password, {
    path: ["confirm_password"],
    message: "Passwords do not match",
  });

type FormValues = z.infer<typeof schema>;

export default function RegisterPage() {
  const { register: registerUser, isAuthenticated, isLoading } = useAuth();
  const router = useRouter();
  const [serverError, setServerError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!isLoading && isAuthenticated) router.replace("/dashboard");
  }, [isAuthenticated, isLoading, router]);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { full_name: "", email: "", organisation_name: "", password: "", confirm_password: "" },
  });

  const onSubmit = async (values: FormValues) => {
    setServerError(null);
    try {
      await registerUser({
        email: values.email,
        password: values.password,
        full_name: values.full_name,
        organisation_name: values.organisation_name,
      });
    } catch (error) {
      setServerError(errorMessage(error));
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center px-6 py-12">
      <div className="w-full max-w-md">
        <Link href="/" className="mb-8 flex items-center gap-2.5">
          <span className="grid h-8 w-8 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-slate-950">
            <Shield className="h-4 w-4" strokeWidth={2.5} />
          </span>
          <span className="text-sm font-semibold tracking-wide">CRA COMPASS</span>
        </Link>

        <h1 className="text-xl font-semibold tracking-tight">Create your organisation</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          You become the organisation admin. Invite analysts and compliance officers afterwards.
        </p>

        <form onSubmit={handleSubmit(onSubmit)} className="mt-6 space-y-4" noValidate>
          {serverError ? <Alert tone="danger">{serverError}</Alert> : null}
          <Field label="Full name" htmlFor="full_name" error={errors.full_name?.message}>
            <Input id="full_name" autoComplete="name" {...register("full_name")} />
          </Field>
          <Field label="Work email" htmlFor="email" error={errors.email?.message}>
            <Input id="email" type="email" autoComplete="email" {...register("email")} />
          </Field>
          <Field label="Organisation" htmlFor="organisation_name" error={errors.organisation_name?.message}>
            <Input id="organisation_name" autoComplete="organization" {...register("organisation_name")} />
          </Field>
          <Field
            label="Password"
            htmlFor="password"
            error={errors.password?.message}
            hint="At least 10 characters with upper case, lower case and a digit."
          >
            <Input id="password" type="password" autoComplete="new-password" {...register("password")} />
          </Field>
          <Field label="Confirm password" htmlFor="confirm_password" error={errors.confirm_password?.message}>
            <Input id="confirm_password" type="password" autoComplete="new-password" {...register("confirm_password")} />
          </Field>
          <Button type="submit" className="w-full" loading={isSubmitting}>
            Create account
          </Button>
        </form>

        <p className="mt-6 text-center text-xs text-muted-foreground">
          Already registered?{" "}
          <Link href="/login" className="font-medium text-primary hover:underline">
            Sign in
          </Link>
        </p>
        <p className="mt-6 text-center text-[11px] text-muted-foreground">
          Registration creates an isolated tenant. Data is never shared across organisations.
        </p>
      </div>
    </div>
  );
}
