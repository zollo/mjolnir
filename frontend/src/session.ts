import { createContext, useContext } from "react";
import type { Me, Role } from "./types";

export const Session = createContext<Me | null>(null);

export function useMe(): Me {
  const me = useContext(Session);
  if (!me) throw new Error("useMe is for signed-in pages");
  return me;
}

export function useCan(role: Role): boolean {
  return useMe().roles.includes(role);
}
