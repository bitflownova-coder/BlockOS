import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "./App";

describe("App shell", () => {
  it("renders the BlockOS title", () => {
    render(<App />);
    expect(screen.getByText(/BlockOS Security Center/)).toBeTruthy();
  });
});
