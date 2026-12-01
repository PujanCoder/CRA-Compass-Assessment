import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "@/components/providers";
import { AuthProvider } from "@/components/auth";

export const metadata: Metadata = {
  title: {
    default: "CRA Compass — Product Security Intelligence & Regulatory Evidence",
    template: "%s · CRA Compass",
  },
  description:
    "Understand vulnerabilities in your software products, investigate product-specific exploitability, and maintain traceable evidence for the EU Cyber Resilience Act.",
  robots: { index: true, follow: true },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="min-h-screen font-sans">
        <Providers>
          <AuthProvider>{children}</AuthProvider>
        </Providers>
      </body>
    </html>
  );
}
