import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { Badge, Button, Field, Input, Progress } from "@/components/ui/primitives";
import { ConfirmDialog } from "@/components/ui/dialog";
import { EmptyState, ErrorState, Pagination, SeverityBadge, StatusBadge, Tabs } from "@/components/ui/states";

describe("primitives", () => {
  it("renders a button with a loading state that blocks interaction", async () => {
    const onClick = vi.fn();
    render(
      <Button loading onClick={onClick}>
        Save
      </Button>,
    );
    const button = screen.getByRole("button", { name: /save/i });
    expect(button).toBeDisabled();
    await userEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it("links a field label to its input for accessibility", () => {
    render(
      <Field label="Product name" htmlFor="product-name">
        <Input id="product-name" />
      </Field>,
    );
    expect(screen.getByLabelText("Product name")).toBeInTheDocument();
  });

  it("renders a badge variant", () => {
    render(<Badge tone="danger">KEV</Badge>);
    expect(screen.getByText("KEV")).toBeInTheDocument();
  });

  it("clamps progress values between 0 and 100", () => {
    const { container } = render(<Progress value={180} />);
    const bar = container.querySelector("div[style]") as HTMLDivElement;
    expect(bar.style.width).toBe("100%");
  });
});

describe("state components", () => {
  it("shows a severity label for unknown severities", () => {
    render(<SeverityBadge severity="unexpected" />);
    expect(screen.getByText("unexpected")).toBeInTheDocument();
  });

  it("humanises assessment statuses", () => {
    render(<StatusBadge status="potentially_affected" />);
    expect(screen.getByText("Potentially Affected")).toBeInTheDocument();
  });

  it("renders an empty state with an action", () => {
    render(<EmptyState title="No SBOMs yet" description="Upload one." action={<Button>Upload</Button>} />);
    expect(screen.getByText("No SBOMs yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Upload" })).toBeInTheDocument();
  });

  it("offers a retry action on error", async () => {
    const onRetry = vi.fn();
    render(<ErrorState message="Request failed" onRetry={onRetry} />);
    await userEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it("disables pagination at the first page", () => {
    render(<Pagination page={1} pages={3} total={60} pageSize={20} onPage={vi.fn()} />);
    expect(screen.getByRole("button", { name: /previous/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /next/i })).toBeEnabled();
  });

  it("reports tab changes", async () => {
    const onChange = vi.fn();
    render(
      <Tabs
        value="all"
        onChange={onChange}
        options={[
          { value: "all", label: "All" },
          { value: "kev", label: "Known exploited" },
        ]}
      />,
    );
    await userEvent.click(screen.getByRole("tab", { name: "Known exploited" }));
    expect(onChange).toHaveBeenCalledWith("kev");
  });
});

describe("confirm dialog", () => {
  it("does not render when closed", () => {
    render(
      <ConfirmDialog
        open={false}
        onClose={vi.fn()}
        onConfirm={vi.fn()}
        title="Delete product"
        description="This cannot be undone."
      />,
    );
    expect(screen.queryByText("Delete product")).not.toBeInTheDocument();
  });

  it("requires an explicit confirmation click", async () => {
    const onConfirm = vi.fn();
    const onClose = vi.fn();
    render(
      <ConfirmDialog
        open
        onClose={onClose}
        onConfirm={onConfirm}
        title="Delete product"
        description="This cannot be undone."
        confirmLabel="Delete product"
        destructive
      />,
    );
    expect(onConfirm).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Delete product" }));
    expect(onConfirm).toHaveBeenCalledOnce();
  });
});
