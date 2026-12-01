import { FlatCompat } from "@eslint/eslintrc";

const compat = new FlatCompat({ baseDirectory: import.meta.dirname });

export default [
  ...compat.extends("next/core-web-vitals"),
  {
    ignores: [".next/**", "node_modules/**", "tests/e2e/**", "next-env.d.ts"],
  },
  {
    rules: {
      "@next/next/no-img-element": "off",
    },
  },
];
