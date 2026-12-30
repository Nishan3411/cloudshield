import * as THREE from "three";
import { mergeGeometries } from "three/examples/jsm/utils/BufferGeometryUtils.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";
import { shapeOf } from "../../frontend/src/iso/kinds.ts";
import { street, terraces, LIP, type Point, type Terraces } from "../../frontend/src/iso/layout.ts";
import { SHAPES } from "./shapes";

export interface Node { id: string; label: string; kind: string; layer: string; attrs: { provider: string } }
export interface Data { nodes: Node[]; edges: { src: string; dst: string; likelihood: number }[]; paths: { score: number; target: number; steps: [number, number, string][] }[] }
export const CLOUDS: [string, string][] = [["aws", "AWS"], ["azure", "Azure"], ["gcp", "Google Cloud"]];
/** From layout (x down the terraces, y along them, z up) to three.js. */
export const v3 = (p: Point) => new THREE.Vector3(p.x, p.z, p.y);
export interface Cell { group: THREE.Group; plot: number; floor: number }
type Keep = <T extends { dispose(): void }>(x: T) => T;

/** Card with fine layers, as model makers stack it. The lines are on the walls only. */
function card(colour: number, keep: Keep, layers = 0): THREE.MeshStandardMaterial {
  const m = keep(new THREE.MeshStandardMaterial({ color: colour, roughness: 0.92, metalness: 0 }));
  if (layers) m.onBeforeCompile = (s) => {
    s.vertexShader = s.vertexShader.replace("#include <common>", "#include <common>\nvarying float vH; varying float vWall;").replace("#include <begin_vertex>", "#include <begin_vertex>\nvH = position.y; vWall = 1. - abs(normal.y);");
    s.fragmentShader = s.fragmentShader.replace("#include <common>", "#include <common>\nvarying float vH; varying float vWall;").replace("#include <color_fragment>", `#include <color_fragment>\nfloat q = vH * ${layers.toFixed(1)}, w = fwidth(q); float seam = 1. - smoothstep(.05, .05 + w * 1.5, abs(fract(q) - .5) ); diffuseColor.rgb *= 1. - .16 * seam * smoothstep(.6, .95, vWall) * clamp(1.2 - w * 1.6, 0., 1.);`);
  };
  return m;
}

function sign(text: string, size: number, colour: string, keep: Keep): THREE.Mesh {
  const c = document.createElement("canvas"), g = c.getContext("2d")!, font = `700 96px "Plus Jakarta Sans Variable", sans-serif`;
  g.font = font; c.width = Math.ceil(g.measureText(text).width) + 16; c.height = 128;
  g.font = font; g.fillStyle = colour; g.textBaseline = "middle"; g.fillText(text, 8, 66);
  const map = keep(new THREE.CanvasTexture(c)); map.colorSpace = THREE.SRGBColorSpace; map.anisotropy = 8;
  const h = size * 1.33, w = (h * c.width) / c.height;
  return new THREE.Mesh(keep(new THREE.PlaneGeometry(w, h).translate(w / 2, 0, 0)), keep(new THREE.MeshBasicMaterial({ map, transparent: true, depthWrite: false })));
}

export interface World { t: Terraces; root: THREE.Group; cells: Cell[]; paper: THREE.MeshStandardMaterial; blue: THREE.MeshStandardMaterial; red: THREE.MeshStandardMaterial; ink: THREE.MeshStandardMaterial; reds: THREE.MeshStandardMaterial[]; target: number; signs: THREE.MeshBasicMaterial[] }

export async function world(data: Data, keep: Keep, pause: () => Promise<void>): Promise<World> {
  const items = data.nodes.map((n) => ({ id: n.id, layer: n.layer, group: n.id === "internet" ? "" : n.attrs.provider })), t = terraces(items, data.edges, CLOUDS), root = new THREE.Group();
  const slab = card(0xf4f8fd, keep, 9), ground = card(0xd9e7f8, keep, 9), paper = card(0xffffff, keep), shade = card(0xb9cbe0, keep), blue = card(0x2f7bff, keep), deep = card(0x0b4bc4, keep), red = card(0xe2475a, keep), ink = card(0x0c1b30, keep), foam = card(0xeaf1f8, keep);
  const cells: Cell[] = [], cell = (plot: number, floor: number) => { let c = cells.find((c) => c.plot === plot && c.floor === floor); if (!c) { const group = new THREE.Group(); root.add(group); cells.push((c = { group, plot, floor })); } return c.group; };
  const put = (into: THREE.Object3D, g: THREE.BufferGeometry, m: THREE.Material) => { const mesh = new THREE.Mesh(keep(g), m); mesh.castShadow = mesh.receiveShadow = true; into.add(mesh); return mesh; };

  t.terraces.forEach((f, i) => {
    const blocks = i === 0 ? [{ id: "", name: "", y0: 0, y1: t.length }] : t.plots;
    blocks.forEach((p, n) => {
      const h = f.z - t.base, into = cell(i === 0 ? -1 : n, i);
      put(into, new RoundedBoxGeometry(f.x1 - f.x0, h, p.y1 - p.y0, 2, 0.02).translate((f.x0 + f.x1) / 2, t.base + h / 2, (p.y0 + p.y1) / 2), i === 0 ? ground : slab);
      if (n === blocks.length - 1) { const room = f.x1 - f.x0 - 0.24, s = sign(f.name, Math.min(0.24, room / (f.name.length * 0.58)), "#55708F", keep); s.position.set(f.x0 + 0.12, Math.max(f.z - 0.26, t.base + 0.24), p.y1 + 0.004); into.add(s); }
      if (i === t.terraces.length - 1) { const s = sign(p.name, 0.26, "#0C1B30", keep); s.rotation.y = Math.PI / 2; s.position.set(f.x1 + 0.004, t.base + 0.26, p.y1 - 0.12); into.add(s); }
    });
  });
  // Large names on the walls, for the moment when the storeys come apart.
  const signs = t.terraces.map((f, i) => {
    const last = i === t.terraces.length - 1, s = sign(f.name, last ? 0.42 : 0.62, "#0C1B30", keep);
    s.rotation.y = Math.PI / 2; s.position.set(f.x1 + 0.006, f.z - (last ? 0.27 : 0.7), t.plots[0]!.y1 - (last ? 1.6 : 0.3)); cell(i === 0 ? -1 : 0, i).add(s);
    return s.material as THREE.MeshBasicMaterial;
  });
  await pause();

  // One mesh for each cell and colour.
  const solid = new Map<string, { into: THREE.Group; m: THREE.Material; parts: THREE.BufferGeometry[] }>(), target = data.paths[0]!.target;
  const reds = data.paths.map(() => red);
  data.nodes.forEach((n, i) => {
    const p = t.spots.get(n.id); if (!p) return;
    const floor = t.terraces.findIndex((f) => f.layer === n.layer), plot = floor === 0 ? -1 : t.plots.findIndex((q) => q.id === n.attrs.provider), into = cell(plot, floor), data = n.layer === "data";
    for (const [g, tone] of SHAPES[shapeOf(n.kind)]!()) {
      const m = data ? (tone === 2 ? deep : blue) : tone === 2 ? shade : paper, key = `${i === target ? "t" : ""}${plot}/${floor}/${m.uuid}`;
      const flat = (g.index ? g.toNonIndexed() : g).translate(p.x, p.z, p.y); flat.deleteAttribute("uv");
      const list = solid.get(key); if (list) list.parts.push(flat); else solid.set(key, { into, m, parts: [flat] });
    }
  });
  await pause();
  for (const { into, m, parts } of solid.values()) put(into, mergeGeometries(parts)!, m);
  await pause();

  // Foam trees, where nothing else stands: on the street and along the free edges.
  let seed = 7; const dice = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const trees = new Map<THREE.Group, THREE.BufferGeometry[]>();
  const tree = (into: THREE.Group, x: number, y: number, z: number, s: number) => {
    const crown = new THREE.IcosahedronGeometry(0.15 * s, 3), pos = crown.attributes.position!;
    for (let i = 0; i < pos.count; i++) { const k = 1 + 0.1 * Math.sin(pos.getX(i) * 61 + pos.getY(i) * 47) * Math.cos(pos.getZ(i) * 53); pos.setXYZ(i, pos.getX(i) * k, pos.getY(i) * k * 1.08, pos.getZ(i) * k); }
    crown.computeVertexNormals();
    const list = trees.get(into) ?? []; trees.set(into, list);
    for (const g of [crown.translate(x, z + 0.32 * s, y), new THREE.CylinderGeometry(0.012, 0.016, 0.22 * s, 8).toNonIndexed().translate(x, z + 0.11 * s, y)]) { g.deleteAttribute("uv"); list.push(g); }
  };
  const top = t.terraces[0]!;
  for (let y = 0.35; y < t.length; y += 0.62 + dice() * 0.5) if (Math.abs(y - t.length / 2) > 0.8) tree(cell(-1, 0), top.x0 + 0.24 + dice() * 0.08, y, top.z, 0.8 + dice() * 0.5);
  t.plots.forEach((p, n) => t.terraces.slice(1).forEach((f, i) => {
    const busy = [...t.spots.entries()].filter(([id]) => data.nodes.find((q) => q.id === id)?.layer === f.layer).map(([, s]) => s);
    for (let k = 0; k < 9; k++) { const x = f.x0 + LIP + 0.2 + dice() * (f.x1 - f.x0 - 2 * LIP - 0.4), y = p.y0 + 0.2 + dice() * (p.y1 - p.y0 - 0.4); if (busy.every((s) => Math.hypot(s.x - x, s.y - y) > 0.82)) { tree(cell(n, i + 1), x, y, f.z, 0.7 + dice() * 0.5); busy.push({ x, y, z: 0 }); } }
  }));
  for (const [into, parts] of trees) put(into, mergeGeometries(parts.map((g) => (g.index ? g.toNonIndexed() : g)))!, foam);
  return { t, root, cells, paper, blue, red, ink, reds, target, signs };
}

/** Lines on the ground, as one mesh. Every vertex knows its line and how far along it is, so each line can grow. */
export function conduits(routes: Point[][], width: number, height: number, colour: number, keep: Keep, glow = false) {
  const parts: THREE.BufferGeometry[] = [], count = routes.length;
  routes.forEach((r, id) => {
    const lengths = r.slice(1).map((p, i) => Math.hypot(p.x - r[i]!.x, p.y - r[i]!.y, p.z - r[i]!.z)), all = lengths.reduce((a, b) => a + b, 0) || 1;
    let at = 0;
    lengths.forEach((len, i) => {
      const a = r[i]!, b = r[i + 1]!, dx = Math.abs(b.x - a.x) + width, dy = Math.abs(b.y - a.y) + width, dz = Math.abs(b.z - a.z) + height;
      const g = new THREE.BoxGeometry(dx, dz, dy).translate((a.x + b.x) / 2, (a.z + b.z) / 2 + height / 2, (a.y + b.y) / 2).toNonIndexed(), pos = g.attributes.position!, info = new Float32Array(pos.count * 3);
      for (let k = 0; k < pos.count; k++) { const s = THREE.MathUtils.clamp(((pos.getX(k) - a.x) * (b.x - a.x) + (pos.getZ(k) - a.y) * (b.y - a.y) + (pos.getY(k) - a.z) * (b.z - a.z)) / (len * len || 1), 0, 1); info[k * 3] = id; info[k * 3 + 1] = (at + s * len) / all; info[k * 3 + 2] = at + s * len; }
      g.deleteAttribute("uv"); g.setAttribute("info", new THREE.BufferAttribute(info, 3)); parts.push(g); at += len;
    });
  });
  const grown = { value: new Array<number>(count).fill(0) }, faint = { value: new Array<number>(count).fill(0) }, time = { value: 0 };
  const m = keep(new THREE.MeshStandardMaterial({ color: colour, roughness: 0.7, transparent: true }));
  m.onBeforeCompile = (s) => {
    Object.assign(s.uniforms, { grown, faint, time });
    s.vertexShader = s.vertexShader.replace("#include <common>", "#include <common>\nattribute vec3 info; varying vec3 vInfo;").replace("#include <begin_vertex>", "#include <begin_vertex>\nvInfo = info;");
    s.fragmentShader = s.fragmentShader.replace("#include <common>", `#include <common>\nvarying vec3 vInfo; uniform float grown[${count}]; uniform float faint[${count}]; uniform float time;`)
      .replace("#include <color_fragment>", `#include <color_fragment>\nint id = int(vInfo.x + .5); if (vInfo.y > grown[id] || grown[id] <= 0.) discard; diffuseColor.a *= 1. - faint[id];${glow ? "\nfloat run = fract(vInfo.z * .55 - time); diffuseColor.rgb = mix(diffuseColor.rgb, vec3(1.), .85 * smoothstep(.9, .97, run) * (1. - faint[id]));" : ""}`);
  };
  const mesh = new THREE.Mesh(keep(mergeGeometries(parts)!), m); mesh.receiveShadow = true; mesh.castShadow = false; mesh.frustumCulled = false;
  return { mesh, grown: grown.value, faint: faint.value, time };
}

export const wayOf = (t: Terraces, data: Data, path: Data["paths"][number]): Point[] => path.steps.flatMap(([a, b], i) => street(t, data.nodes[a]!.id, data.nodes[b]!.id).slice(i ? 1 : 0));
