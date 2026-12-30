"use client";

import { useMemo } from "react";
import data from "@/data/model.json";
import { Model } from "../../frontend/src/iso/model.tsx";
import type { AttackPath, Graph } from "../../frontend/src/types.ts";

const graph = data as unknown as Graph, ids = data.nodes.map((n) => n.id);
const paths = data.paths.map((p, i) => ({ id: String(i), score: p.score, target: ids[p.target], nodes: [ids[p.steps[0]![0] as number], ...p.steps.map((s) => ids[s[1] as number])], steps: p.steps.map((s) => ({ src: ids[s[0] as number], dst: ids[s[1] as number], kind: s[2] })) })) as unknown as AttackPath[];

/** The app's own drawing of the account, with the open paths in red and the closed ones dashed. */
export default function ModelView({ open }: { open: number }) {
  const [left, gone] = useMemo(() => [paths.filter((_, i) => open >> i & 1), paths.filter((_, i) => !(open >> i & 1))], [open]);
  return <Model g={graph} routes={left} cut={gone} label={`Model of the account. ${left.length} paths to sensitive data are open and ${gone.length} are closed.`} />;
}
