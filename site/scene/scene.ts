import * as THREE from "three";
import { street } from "../../frontend/src/iso/layout.ts";
import { person } from "./shapes";
import { conduits, v3, wayOf, world, type Data } from "./world";

export interface Mark { x: number; y: number; show: number }
export interface Scene { set(s: number, now?: boolean): void; pointer(x: number, y: number): void; resize(): void; run(on: boolean): void; dispose(): void }
interface Options { still: boolean; small: boolean; onReady(): void; onFrame(marks: Mark[], s: number): void }

const { clamp, lerp, smoothstep } = THREE.MathUtils, D = Math.PI / 180;
const at = (list: number[], s: number) => { const i = clamp(Math.floor(s), 0, list.length - 2), t = smoothstep(s - i, 0.08, 0.92); return lerp(list[i]!, list[i + 1]!, t); };
const between = (s: number, a: number, b: number, c = 99, d = 100) => smoothstep(s, a, b) * (1 - smoothstep(s, c, d));

//                hero  apart storey lines paths bucket closed rest
const HEIGHT =   [15.5, 20,   19,    14.5, 13.5, 3.6,   3.9,   16];   // of the world that fits in the window
const WIDTH =    [21.8, 24.6, 22.4,  21.8, 21.8, 5.2,   5.4,   21.8];   // that has to fit on a narrow window
const AZIMUTH =  [47,   40,   51,    45,   45,   53,    37,    45];
const RISE =     [33,   31,   20,    40,   36,   30,    33,    34];
const SIDE =     [0.18, 0.17, 0.175, 0.18, 0.18, 0.17,  0.17,  0.18];  // how far right of the middle, for the text
const BLUE = new THREE.Color(0x2f7bff), RED = new THREE.Color(0xe2475a);
const breathe = () => new Promise<void>((ok) => setTimeout(ok));

export async function createScene(canvas: HTMLCanvasElement, data: Data, o: Options): Promise<Scene> {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
  renderer.toneMapping = THREE.NoToneMapping;
  // Asking a shader for errors makes the page wait for it.
  renderer.debug.checkShaderErrors = process.env.NODE_ENV !== "production";
  renderer.shadowMap.enabled = true; renderer.shadowMap.type = THREE.PCFShadowMap; renderer.shadowMap.autoUpdate = false;
  const junk: { dispose(): void }[] = [renderer], keep = <T extends { dispose(): void }>(x: T): T => { junk.push(x); return x; };
  const scene = new THREE.Scene(), camera = new THREE.OrthographicCamera(-1, 1, 1, -1, 0.1, 120);
  await document.fonts.load('700 96px "Plus Jakarta Sans Variable"').catch(() => {});
  await breathe();
  const w = await world(data, keep, breathe), { t, root } = w; scene.add(root);

  const sun = new THREE.DirectionalLight(0xfffaf2, 2.05), middle = new THREE.Vector3(t.depth / 2, 0.6, t.length / 2);
  sun.position.set(middle.x - 7, 17, middle.z + 9); sun.target.position.copy(middle); sun.castShadow = true;
  const size = o.small ? 1024 : 2048; sun.shadow.mapSize.set(size, size); sun.shadow.radius = 5; sun.shadow.bias = -0.0006; sun.shadow.normalBias = 0.025;
  Object.assign(sun.shadow.camera, { left: -13, right: 13, top: 13, bottom: -13, near: 1, far: 50 });
  scene.add(sun, sun.target, new THREE.HemisphereLight(0xf3f8ff, 0xb9cfe8, 1.72));
  const floor = new THREE.Mesh(keep(new THREE.PlaneGeometry(90, 90).rotateX(-Math.PI / 2)), keep(new THREE.ShadowMaterial({ color: 0x1d4a86, opacity: 0.17 })));
  floor.position.set(middle.x, t.base, middle.z); floor.receiveShadow = true; scene.add(floor);
  await breathe();

  const seen = new Set<string>(), ways = data.edges.filter((e) => { const k = e.src + "\n" + e.dst; return !seen.has(k) && seen.add(k); }).map((e) => street(t, e.src, e.dst)).filter((r) => r.length > 1);
  const all = conduits(ways, 0.035, 0.012, 0x7d99b8, keep), attack = conduits(data.paths.map((p) => wayOf(t, data, p)), 0.075, 0.035, 0xdb3048, keep, true);
  root.add(all.mesh, attack.mesh);
  await breathe();

  // The bucket, what lies in it, whoever comes for it, and the case that closes it.
  const spot = v3(t.spots.get(data.nodes[w.target]!.id)!), hot = keep(w.blue.clone());
  root.traverse((m) => { if (m instanceof THREE.Mesh && m.material === w.blue) { m.geometry.computeBoundingBox(); const b = m.geometry.boundingBox as THREE.Box3, c = b.getCenter(new THREE.Vector3()); if (Math.hypot(c.x - spot.x, c.z - spot.z) < 0.06 && b.max.x - b.min.x < 0.7) m.material = hot; } });
  const make = (g: THREE.BufferGeometry, m: THREE.Material, into: THREE.Object3D) => { const mesh = new THREE.Mesh(keep(g), m); mesh.castShadow = mesh.receiveShadow = true; into.add(mesh); return mesh; };
  const files = new THREE.Group(); files.position.copy(spot); root.add(files);
  for (let i = 0; i < 6; i++) { const f = make(new THREE.BoxGeometry(0.17, 0.24, 0.007), w.paper, files); f.position.set(Math.cos(i * 1.9) * 0.07, 0.3 + (i % 3) * 0.025, Math.sin(i * 1.9) * 0.07); f.rotation.set((i % 2 ? 0.2 : -0.16), i * 0.9, (i - 2.5) * 0.09); }
  const figure = new THREE.Group(); root.add(figure);
  for (const [g] of person(0, 0, 0.92)) make(g, w.ink, figure);
  const glass = keep(new THREE.MeshPhysicalMaterial({ color: 0x5b97ff, transparent: true, opacity: 0.26, roughness: 0.12, side: THREE.DoubleSide, depthWrite: false })), solid = keep(new THREE.MeshStandardMaterial({ color: 0x1465ed, roughness: 0.6 }));
  const case_ = new THREE.Group(); case_.position.copy(spot); root.add(case_);
  const wall = new THREE.Mesh(keep(new THREE.CylinderGeometry(0.37, 0.37, 0.62, 56, 1, true).translate(0, 0.31, 0)), glass), lid = new THREE.Group(); case_.add(wall, lid);
  make(new THREE.CylinderGeometry(0.4, 0.4, 0.05, 56), solid, lid); make(new THREE.SphereGeometry(0.055, 24, 16).translate(0, 0.07, 0), solid, lid);
  const foot = make(new THREE.TorusGeometry(0.385, 0.022, 12, 64).rotateX(Math.PI / 2), solid, case_);
  const way = wayOf(t, data, data.paths[0]!).map(v3), far = way.slice(1).map((p, i) => p.distanceTo(way[i]!)), whole = far.reduce((a, b) => a + b, 0);
  const along = (k: number, out: THREE.Vector3) => { let left = clamp(k, 0, 1) * whole; for (let i = 0; i < far.length; i++) { if (left <= far[i]! || i === far.length - 1) return out.lerpVectors(way[i]!, way[i + 1]!, far[i] ? Math.min(1, left / far[i]!) : 0); left -= far[i]!; } return out; };

  let W = 1, H = 1, goal = 0, s = 0, going = false, frame = 0, last = 0, clock = 0, px = 0, py = 0, sx = 0, sy = 0, ratio = 1, slow = 0, count = 0, moved = true, dead = false, ready = false;
  const eye = new THREE.Vector3(), look = new THREE.Vector3(), p = new THREE.Vector3(), foots = new THREE.Vector3();

  const pose = () => {
    const apart = at([0, 1, 0, 0, 0, 0, 0, 0], s), storey = at([0, 0, 1, 0, 0, 0, 0, 0], s), mid = (t.plots.length - 1) / 2;
    for (const c of w.cells) c.group.position.set(c.plot < 0 ? -apart * 0.9 : 0, (t.terraces.length - 1 - c.floor) * 0.95 * storey, c.plot < 0 ? 0 : (c.plot - mid) * apart * 2.1);
    for (const m of w.signs) { m.opacity = smoothstep(storey, 0.4, 0.9); m.visible = m.opacity > 0; }
    const bare = apart + storey < 0.02; all.mesh.visible = attack.mesh.visible = files.visible = bare || false;
    const n = t.plots.findIndex((q) => q.id === data.nodes[w.target]!.attrs.provider), k = t.terraces.findIndex((f) => f.layer === data.nodes[w.target]!.layer);
    files.position.copy(spot).add(p.set(0, (t.terraces.length - 1 - k) * 0.95 * storey, (n - mid) * apart * 2.1)); files.visible = true;
    const draw = smoothstep(s, 2.45, 3.05), gone = smoothstep(s, 3.5, 3.9);
    for (let i = 0; i < all.grown.length; i++) { all.grown[i] = clamp(draw * 1.6 - (i / all.grown.length) * 0.6, 0, 1); all.faint[i] = Math.max(gone * 0.72, 0); }
    const shut = smoothstep(s, 5.4, 5.8);
    for (let i = 0; i < attack.grown.length; i++) {
      const first = i === 0, start = s < 0.5 ? 1 - smoothstep(s, 0.02, 0.2) : clamp(smoothstep(s, 3.35, 4) * 1.7 - (i / attack.grown.length) * 0.7, 0, 1);
      attack.grown[i] = first ? (s > 5 ? 1 - shut : start) : start; attack.faint[i] = first ? 0 : between(s, 4.3, 4.8, 6.2, 6.8) * 0.8;
    }
    hot.color.lerpColors(BLUE, RED, between(s, 3.7, 4.2, 5.5, 5.8));
    figure.visible = s > 4.2 && s < 5.75; along((smoothstep(s, 4.25, 4.93) - smoothstep(s, 5.3, 5.75)) * (1 - 0.43 / whole), foots); figure.position.copy(foots); figure.position.y += o.still ? 0 : Math.abs(Math.sin(foots.x * 9 + foots.z * 9)) * 0.03;
    const closed = smoothstep(s, 5.25, 5.7), fall = smoothstep(s, 5.5, 5.95); case_.visible = closed > 0.01;
    wall.scale.y = Math.max(0.01, closed); foot.position.y = 0.02; lid.position.y = lerp(2.6, 0.645, fall); lid.visible = fall > 0.01;
  };
  const aim = () => {
    const narrow = W / H < 0.95, a = (at(AZIMUTH, s) + sx * 5) * D, e = (at(RISE, s) - sy * 3) * D, close = between(s, 4.15, 4.95, 6.15, 6.9), storey = at([0, 0, 1, 0, 0, 0, 0, 0], s);
    look.copy(middle).add(p.set(0, 0.3 + storey * 2, 0)).lerp(p.copy(spot).add(new THREE.Vector3(-0.15, 0.3, 0)), close);
    eye.set(Math.sin(a) * Math.cos(e), Math.sin(e), Math.cos(a) * Math.cos(e)).multiplyScalar(45).add(look);
    camera.position.copy(eye); camera.lookAt(look);
    const free = narrow ? 1 : 0.64, tall = Math.max(at(HEIGHT, s), at(WIDTH, s) / (W / H) / free), wide = tall * (W / H), dx = narrow ? 0 : -at(SIDE, s) * wide, dy = narrow ? -lerp(0.17, 0.1, smoothstep(s, 0, 1)) * tall : 0;
    camera.left = -wide / 2 + dx; camera.right = wide / 2 + dx; camera.top = tall / 2 + dy; camera.bottom = -tall / 2 + dy; camera.updateProjectionMatrix();
  };
  const marks: Mark[] = [];
  const mark = (i: number, v: THREE.Vector3, show: number) => { v.project(camera); marks[i] = { x: ((v.x + 1) / 2) * W, y: ((1 - v.y) / 2) * H, show }; };
  const tell = () => {
    const apart = at([0, 1, 0, 0, 0, 0, 0, 0], s), mid = (t.plots.length - 1) / 2;
    t.plots.forEach((q, i) => mark(i, p.set(t.depth, t.base, (q.y0 + q.y1) / 2 + (i - mid) * apart * 2.1), smoothstep(apart, 0.75, 1)));
    mark(3, p.copy(spot).add(new THREE.Vector3(0, 0.95, 0)), between(s, 4.7, 4.95, 6.1, 6.3));
    o.onFrame(marks, s);
  };
  const render = () => { pose(); aim(); if (moved) { renderer.shadowMap.needsUpdate = true; moved = false; } renderer.render(scene, camera); tell(); };
  const tick = (now: number) => {
    if (!going) return;
    frame = requestAnimationFrame(tick);
    const dt = Math.min(0.05, (now - last) / 1000 || 0.016); last = now; clock += dt;
    const before = s; s = o.still ? goal : THREE.MathUtils.damp(s, goal, 7, dt); if (Math.abs(s - goal) < 0.0005) s = goal;
    if (s !== before) moved = true;
    sx = THREE.MathUtils.damp(sx, px, 3, dt); sy = THREE.MathUtils.damp(sy, py, 3, dt); attack.time.value = o.still ? 0.5 : clock * 0.5;
    // Fewer pixels when a slow machine falls behind.
    if (dt > 0.024) slow++; if (++count >= 90) { if (slow > 40 && ratio > 1) { ratio = Math.max(1, ratio - 0.35); resize(); } slow = count = 0; }
    render();
  };
  const resize = () => { const r = canvas.getBoundingClientRect(); W = Math.max(1, r.width); H = Math.max(1, r.height); renderer.setPixelRatio(Math.min(devicePixelRatio, ratio)); renderer.setSize(W, H, false); if (ready && !going && !dead) render(); };
  ratio = Math.min(devicePixelRatio, 2); resize(); pose(); aim();
  // Nothing is drawn before the shaders are ready: the first frame would wait for them, and so would the page.
  await renderer.compileAsync(scene, camera); ready = true;
  await breathe();
  render(); o.onReady();
  return {
    set(v, now) { goal = v; if (now) { s = v; moved = true; } if (o.still || !going) { s = v; moved = true; render(); } },
    pointer(x, y) { if (!o.still) { px = x; py = y; } },
    resize,
    run(on) { if (on === going) return; if (on && o.still) { render(); return; } going = on; if (on) { last = performance.now(); frame = requestAnimationFrame(tick); } else cancelAnimationFrame(frame); },
    dispose() { dead = true; going = false; cancelAnimationFrame(frame); for (const x of junk) x.dispose(); },
  };
}
