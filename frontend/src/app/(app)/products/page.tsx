"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { toast } from "sonner";
import { Boxes, Plus, Search } from "lucide-react";

import { useAuth } from "@/components/auth";
import { api, errorMessage } from "@/lib/api";
import type { Page, Product } from "@/lib/types";
import { formatDate } from "@/lib/utils";
import { Button, Field, Input, Select, Textarea } from "@/components/ui/primitives";
import { Dialog } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableEmpty, TableHead, TableHeader, TableRow, TableSkeleton } from "@/components/ui/table";
import { EmptyState, ErrorState, PageHeader, Pagination } from "@/components/ui/states";

const blankToUndefined = (value: unknown) =>
  typeof value === "string" && value.trim() === "" ? undefined : value;

const productSchema = z.object({
  name: z.string().min(2, "Enter a product name").max(200),
  version: z.string().min(1, "Enter a version").max(80),
  manufacturer: z.preprocess(blankToUndefined, z.string().max(200).optional()),
  description: z.preprocess(blankToUndefined, z.string().max(4000).optional()),
  category: z.preprocess(blankToUndefined, z.string().max(120).optional()),
  deployment_model: z.preprocess(blankToUndefined, z.string().max(120).optional()),
  technical_contact: z.preprocess(
    blankToUndefined,
    z.string().email("Enter a valid email address").max(200).optional(),
  ),
});

type ProductForm = z.infer<typeof productSchema>;

export default function ProductsPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [status, setStatus] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const [debounced, setDebounced] = React.useState("");

  React.useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["products", page, debounced, status],
    queryFn: () =>
      api.get<Page<Product>>("/api/v1/products", {
        page,
        page_size: 20,
        q: debounced || undefined,
        status: status || undefined,
      }),
  });

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<ProductForm>({ resolver: zodResolver(productSchema) });

  const createProduct = useMutation({
    mutationFn: (values: ProductForm) => api.post<Product>("/api/v1/products", values),
    onSuccess: async () => {
      toast.success("Product created");
      setOpen(false);
      reset();
      await queryClient.invalidateQueries({ queryKey: ["products"] });
    },
    onError: (err) => toast.error(errorMessage(err)),
  });

  return (
    <div>
      <PageHeader
        eyebrow="Portfolio"
        title="Products"
        description="Software products under your responsibility, each with versions, SBOMs and vulnerability history."
        actions={
          can("product:write") ? (
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> New product
            </Button>
          ) : null
        }
      />

      <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder="Search by name, manufacturer or description"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
              setPage(1);
            }}
            aria-label="Search products"
          />
        </div>
        <Select
          className="sm:w-48"
          value={status}
          onChange={(event) => {
            setStatus(event.target.value);
            setPage(1);
          }}
          aria-label="Filter by status"
        >
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="archived">Archived</option>
        </Select>
      </div>

      {isError ? (
        <ErrorState message={errorMessage(error)} onRetry={() => refetch()} />
      ) : (
        <div className="card-surface">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Product</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Manufacturer</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">SBOMs</TableHead>
                <TableHead className="text-right">Findings</TableHead>
                <TableHead className="text-right">Critical</TableHead>
                <TableHead>Created</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {isLoading ? (
                <TableSkeleton rows={6} columns={8} />
              ) : data && data.items.length > 0 ? (
                data.items.map((product) => (
                  <TableRow key={product.id}>
                    <TableCell>
                      <Link href={`/products/${product.id}`} className="font-medium hover:underline">
                        {product.name}
                      </Link>
                      {product.description ? (
                        <p className="line-clamp-1 max-w-md text-[11px] text-muted-foreground">{product.description}</p>
                      ) : null}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{product.version}</TableCell>
                    <TableCell className="text-muted-foreground">{product.manufacturer ?? "—"}</TableCell>
                    <TableCell>
                      <span className="text-xs capitalize">{product.status}</span>
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{product.sbom_count}</TableCell>
                    <TableCell className="text-right tabular-nums">{product.vulnerability_count}</TableCell>
                    <TableCell className="text-right">
                      <span
                        className={
                          product.critical_count > 0
                            ? "font-medium tabular-nums text-rose-600 dark:text-rose-400"
                            : "text-muted-foreground tabular-nums"
                        }
                      >
                        {product.critical_count}
                      </span>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatDate(product.created_at)}</TableCell>
                  </TableRow>
                ))
              ) : (
                <TableEmpty colSpan={8} message="No products match the current filters." />
              )}
            </TableBody>
          </Table>
          {data ? (
            <Pagination page={data.page} pages={data.pages} total={data.total} pageSize={data.page_size} onPage={setPage} />
          ) : null}
        </div>
      )}

      {!isLoading && data?.total === 0 && !debounced && !status ? (
        <div className="mt-4">
          <EmptyState
            title="No products yet"
            description="Create your first product to attach an SBOM and start correlating vulnerability intelligence."
            icon={<Boxes className="h-5 w-5" />}
            action={can("product:write") ? <Button onClick={() => setOpen(true)}>Create product</Button> : undefined}
          />
        </div>
      ) : null}

      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title="New product"
        description="Product metadata supports your technical documentation and CRA evidence."
        footer={
          <>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button form="product-form" type="submit" loading={isSubmitting || createProduct.isPending}>
              Create product
            </Button>
          </>
        }
      >
        <form id="product-form" className="space-y-4" onSubmit={handleSubmit((values) => createProduct.mutate(values))}>
          <Field label="Product name" htmlFor="name" error={errors.name?.message}>
            <Input id="name" {...register("name")} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Version" htmlFor="version" error={errors.version?.message}>
              <Input id="version" placeholder="1.0.0" {...register("version")} />
            </Field>
            <Field label="Manufacturer" htmlFor="manufacturer" error={errors.manufacturer?.message}>
              <Input id="manufacturer" {...register("manufacturer")} />
            </Field>
          </div>
          <Field label="Description" htmlFor="description" error={errors.description?.message}>
            <Textarea id="description" placeholder="What the product does and who uses it." {...register("description")} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Category" htmlFor="category" error={errors.category?.message}>
              <Input id="category" placeholder="payment gateway" {...register("category")} />
            </Field>
            <Field label="Deployment model" htmlFor="deployment_model" error={errors.deployment_model?.message}>
              <Input id="deployment_model" placeholder="cloud / on-premise / hybrid" {...register("deployment_model")} />
            </Field>
          </div>
          <Field label="Technical contact" htmlFor="technical_contact" error={errors.technical_contact?.message}>
            <Input id="technical_contact" placeholder="security@example.com" {...register("technical_contact")} />
          </Field>
        </form>
      </Dialog>
    </div>
  );
}
