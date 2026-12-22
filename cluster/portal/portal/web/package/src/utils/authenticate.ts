import { focusManager, type QueryClient } from "@tanstack/react-query";
import { useSyncExternalStore } from "react";

let path: string | undefined;
let isDismissed = false;
const listeners = new Set<() => void>();

const setPath = (value: string | undefined) => {
  path = value;
  listeners.forEach((listener) => listener());
};

export const getAuthenticatePath = (error: unknown): string | undefined => {
  const meta = (error as { meta?: Record<string, unknown> } | null)?.meta;
  const value = meta?.["x-octelium-authenticate"];
  return typeof value === "string" && value.startsWith("/authenticators/")
    ? value
    : undefined;
};

export const onQueryDenied = (error: unknown) => {
  const value = getAuthenticatePath(error);
  if (value && !isDismissed) setPath(value);
};

export const onMutationDenied = (error: unknown) => {
  const value = getAuthenticatePath(error);
  if (value) setPath(value);
};

export const dismissAuthenticate = () => {
  isDismissed = true;
  setPath(undefined);
};

export const openAuthenticate = (queryClient: QueryClient, url: string) => {
  isDismissed = false;
  setPath(undefined);
  window.open(url, "_blank", "noopener");

  const unsubscribe = focusManager.subscribe((isFocused) => {
    if (!isFocused) return;
    unsubscribe();
    queryClient.refetchQueries(
      {
        type: "active",
        predicate: (query) => query.state.status === "error",
      },
      { cancelRefetch: false },
    );
  });
};

export const useAuthenticatePath = () =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    () => path,
  );
