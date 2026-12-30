import * as THREE from "three";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

/** The small buildings of the app's model, as solid bodies. Each part has a tone: 0 paper, 1 shaded, 2 dark. */
export type Part = [THREE.BufferGeometry, 0 | 1 | 2];
const box = (x: number, y: number, z: number, w: number, d: number, h: number, tone: Part[1] = 0): Part => {
  const g = Math.min(w, d, h) > 0.05 ? new RoundedBoxGeometry(w, h, d, 2, 0.012) : new THREE.BoxGeometry(w, h, d);
  return [g.translate(x, z + h / 2, y), tone];
};
const drum = (x: number, y: number, z: number, r: number, h: number, top = r, tone: Part[1] = 0, sides = 40): Part => [new THREE.CylinderGeometry(top, r, h, sides).translate(x, z + h / 2, y), tone];
const ball = (x: number, y: number, z: number, r: number, tone: Part[1] = 0): Part => [new THREE.SphereGeometry(r, 24, 16).translate(x, z, y), tone];
export const person = (x: number, y: number, s: number): Part[] => [drum(x, y, 0, 0.13 * s, 0.34 * s, 0.05 * s, 0, 24), ball(x, y, 0.42 * s, 0.09 * s)];

const pot = (): Part => {
  const p = [[0, 0], [0.19, 0], [0.265, 0.34], [0.235, 0.34], [0.175, 0.05], [0, 0.05]].map(([x, y]) => new THREE.Vector2(x, y));
  return [new THREE.LatheGeometry(p, 40), 0];
};
const wedge = (): Part => {
  const s = new THREE.Shape(); s.moveTo(-0.26, 0); s.lineTo(0.26, 0); s.lineTo(-0.26, 0.48);
  return [new THREE.ExtrudeGeometry(s, { depth: 0.4, bevelEnabled: false }).translate(0, 0, -0.2), 0];
};
const badge = (): Part => {
  const s = new THREE.Shape(); s.moveTo(-0.2, 0); s.lineTo(0.2, 0); s.lineTo(0.2, 0.54); s.lineTo(-0.2, 0.54);
  const h = new THREE.Path(); h.absarc(0, 0.37, 0.085, 0, Math.PI * 2, true); s.holes.push(h);
  return [new THREE.ExtrudeGeometry(s, { depth: 0.1, bevelEnabled: false, curveSegments: 20 }).translate(0, 0, -0.05).rotateY(Math.PI / 2), 0];
};

export const SHAPES: Record<string, () => Part[]> = {
  bucket: () => [pot()],
  database: () => [drum(0, 0, 0, 0.26, 0.13), drum(0, 0, 0.13, 0.22, 0.04, 0.22, 2), drum(0, 0, 0.17, 0.26, 0.13), drum(0, 0, 0.3, 0.22, 0.04, 0.22, 2), drum(0, 0, 0.34, 0.26, 0.13)],
  server: () => [box(0, 0, 0, 0.44, 0.44, 0.6), ...[0.14, 0.27, 0.4].map((z) => box(0, 0.217, z, 0.32, 0.02, 0.045, 2)), ...[0.14, 0.27, 0.4].map((z) => box(0.217, 0, z, 0.02, 0.32, 0.045, 2))],
  function: () => [wedge()],
  gate: () => [box(0, -0.25, 0, 0.16, 0.14, 0.44), box(0, 0.25, 0, 0.16, 0.14, 0.44), box(0, 0, 0.44, 0.18, 0.66, 0.1)],
  tile: () => [-0.22, 0, 0.22].flatMap((x) => [-0.22, 0, 0.22].map((y) => box(x, y, 0, 0.2, 0.2, 0.06))),
  court: () => [box(0, -0.3, 0, 0.72, 0.12, 0.17), box(0, 0.3, 0, 0.72, 0.12, 0.17), box(-0.3, 0, 0, 0.12, 0.48, 0.17), box(0.3, 0, 0, 0.12, 0.48, 0.17)],
  person: () => person(0, 0, 1.15),
  people: () => [...person(-0.16, -0.16, 0.95), ...person(-0.05, 0.2, 0.95), ...person(0.2, -0.02, 1)],
  badge: () => [badge(), box(0, 0, 0, 0.26, 0.46, 0.05)],
  tower: () => [box(0, 0, 0, 0.44, 0.44, 0.22), box(0, 0, 0.22, 0.31, 0.31, 0.34), box(0, 0, 0.56, 0.18, 0.18, 0.28)],
  safe: () => [box(0, 0, 0, 0.44, 0.44, 0.44), [new THREE.CylinderGeometry(0.12, 0.12, 0.04, 32).rotateZ(Math.PI / 2).translate(0.23, 0.22, 0), 2], [new THREE.CylinderGeometry(0.05, 0.05, 0.05, 20).rotateZ(Math.PI / 2).translate(0.25, 0.22, 0), 0]],
  key: () => [drum(0, 0, 0, 0.25, 0.1), drum(0, 0, 0.1, 0.11, 0.3)],
  sheets: () => [0, 0.075, 0.15, 0.225, 0.3].map((z, i) => box(i % 2 ? 0.02 : -0.01, i % 3 ? 0.01 : -0.02, z, 0.46, 0.36, 0.045)),
  disk: () => [box(0, 0, 0, 0.5, 0.4, 0.15), box(0, 0, 0.19, 0.5, 0.4, 0.15)],
  street: () => [drum(0, 0, 0, 0.36, 0.04), drum(0, 0, 0.04, 0.29, 0.015, 0.29, 2), drum(0, 0, 0.045, 0.25, 0.02), drum(0, 0, 0.06, 0.13, 0.012, 0.13, 2), drum(0, 0, 0.062, 0.09, 0.016)],
};
