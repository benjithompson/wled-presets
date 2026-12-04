// The yard's camera: where the front view looks at the yard from, as a camera in a 3D editor.
// It stands somewhere in the yard (a position), looks some way (turned, tilted and rolled) and
// sees in perspective or straight on (orthographic, "isometric": no perspective, sizes as they
// are). The picture of the house is what it sees: the front view draws the yard through it, so
// the objects line up with the picture, and the effects drawn as a picture from the street use
// the same frame. A shift moves the picture under the camera (a lens shift), so the yard can be
// put in place without changing its perspective.
//
// Without a camera, the front view is the plain one: straight on from far away, x across and
// y down, as the layout's coordinates are.

import type { FrontView, Layout } from './layout.ts';

export const CAMERA_PROJECTIONS = ['perspective', 'orthographic'] as const;
export type CameraProjection = (typeof CAMERA_PROJECTIONS)[number];

/** The camera's limits. Turned farther, the front wall would be seen edge on and objects could not be placed in the front view. */
export const CAMERA_LIMITS = {
  yaw: 80,
  pitch: { min: -45, max: 85 },
  roll: 45,
  fov: { min: 5, max: 150 },
  shift: 2
} as const;

export interface YardCamera {
  /** Where it is, in layout units, as a Point: x across, y down (as in the picture), z toward the street from the front wall. */
  x: number;
  y: number;
  z: number;
  /** Turned about the upright axis, in degrees: more looks from farther to the right (as seen from the street), less from the left. */
  yaw: number;
  /** Looking down, in degrees (minus: up). */
  pitch: number;
  /** Tipped about its line of sight, in degrees: more turns the yard clockwise in the picture. */
  roll?: number;
  projection: CameraProjection;
  /** Perspective: how much it sees across the picture, in degrees. */
  fov: number;
  /** Orthographic: how much it sees across the picture, in layout units. */
  width: number;
  /** A lens shift: the yard moves across (more: to the right) and down the picture, as a share of the picture's width. The perspective stays. */
  shiftX?: number;
  shiftY?: number;
}

type Vec = [number, number, number];

/** A camera worked out for drawing: its place, its directions in the yard (x, y down, z toward the street), and the picture's scale and middle. */
export interface CameraView {
  pos: Vec;
  /** To the right in the picture, down in the picture, and back toward the camera (it looks along -back). */
  right: Vec;
  down: Vec;
  back: Vec;
  /** Perspective: the focal length, in picture units (layout units across the picture); null: orthographic. */
  f: number | null;
  /** Orthographic: picture units per layout unit. */
  s: number;
  /** Where the line of sight meets the picture (shift included). */
  u0: number;
  v0: number;
}

const rad = (d: number) => (d * Math.PI) / 180;
const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));
const dot = (a: Vec, x: number, y: number, z: number) => a[0] * x + a[1] * y + a[2] * z;

/** The camera's directions: to the right and down in the picture, and back toward the camera. */
export function cameraBasis(c: Pick<YardCamera, 'yaw' | 'pitch' | 'roll'>): { right: Vec; down: Vec; back: Vec } {
  const t = rad(clamp(c.yaw, -CAMERA_LIMITS.yaw, CAMERA_LIMITS.yaw));
  const p = rad(clamp(c.pitch, CAMERA_LIMITS.pitch.min, CAMERA_LIMITS.pitch.max));
  const r = rad(clamp(c.roll ?? 0, -CAMERA_LIMITS.roll, CAMERA_LIMITS.roll));
  // Out toward the street, turned to the right by yaw and raised by pitch (up is -y).
  const back: Vec = [Math.sin(t) * Math.cos(p), -Math.sin(p), Math.cos(t) * Math.cos(p)];
  const right0: Vec = [Math.cos(t), 0, -Math.sin(t)];
  const down0: Vec = [Math.sin(t) * Math.sin(p), Math.cos(p), Math.cos(t) * Math.sin(p)];
  const [cr, sr] = [Math.cos(r), Math.sin(r)];
  // Rolled: the picture's axes turn about the line of sight.
  const right: Vec = [0, 1, 2].map((k) => right0[k] * cr - down0[k] * sr) as Vec;
  const down: Vec = [0, 1, 2].map((k) => down0[k] * cr + right0[k] * sr) as Vec;
  return { right, down, back };
}

/** The ground's y in a layout (as layoutGround, without importing it). */
const groundOf = (l: Pick<Layout, 'groundY' | 'height'>) => l.groundY ?? l.height;

/**
 * The camera of an old front view angle (yaw, pitch, distance and shift about the middle of the
 * front wall at the ground), seeing exactly what it saw: in perspective from its distance, else
 * straight on.
 */
export function legacyCamera(v: FrontView, l: Pick<Layout, 'width' | 'height' | 'groundY'>): YardCamera | null {
  const yaw = clamp(v.yaw ?? 0, -CAMERA_LIMITS.yaw, CAMERA_LIMITS.yaw);
  const pitch = clamp(v.pitch ?? 0, 0, CAMERA_LIMITS.pitch.max);
  const dist = v.distance && v.distance > 0 ? v.distance : null;
  const shift = Number.isFinite(v.shift) ? v.shift! : 0;
  if (!yaw && !pitch && !dist && !shift) return null;
  const W = l.width;
  const ground = groundOf(l);
  const { back } = cameraBasis({ yaw, pitch });
  // It looked at the pivot: the middle of the front wall at the ground, which stayed in place.
  const away = dist ?? Math.max(W, 2000);
  const tidy = (n: number) => Math.round(n * 1e6) / 1e6;
  return {
    x: tidy(W / 2 + away * back[0]),
    y: tidy(ground + away * back[1]),
    z: tidy(away * back[2]),
    yaw,
    pitch,
    projection: dist ? 'perspective' : 'orthographic',
    fov: tidy(dist ? (2 * Math.atan(W / 2 / dist) * 180) / Math.PI : 50),
    width: W,
    ...(shift ? { shiftX: tidy(shift / W) } : {}),
    ...(ground !== l.height / 2 ? { shiftY: tidy((ground - l.height / 2) / W) } : {})
  };
}

/** The layout's camera: its own, or the one its old front view angle made; null for the plain front view. */
export function cameraOf(l: Pick<Layout, 'width' | 'height' | 'groundY' | 'camera' | 'frontView'> | null | undefined): YardCamera | null {
  if (!l) return null;
  if (l.camera) return l.camera;
  return l.frontView ? legacyCamera(l.frontView, l) : null;
}

/**
 * A camera that sees what the plain front view shows, standing in the street at eye height
 * (`eye` layout units over the ground) `away` from the front wall: the start for a new one.
 */
export function plainCamera(l: Pick<Layout, 'width' | 'height' | 'groundY'>, eye: number, away: number): YardCamera {
  const y = groundOf(l) - eye;
  return { x: l.width / 2, y, z: away, yaw: 0, pitch: 0, projection: 'orthographic', fov: 50, width: l.width, ...(y !== l.height / 2 ? { shiftY: (y - l.height / 2) / l.width } : {}) };
}

/** How far in front of the camera a point is (along its line of sight). */
export function depthOf(v: CameraView, x: number, y: number, z: number) {
  return -dot(v.back, x - v.pos[0], y - v.pos[1], z - v.pos[2]);
}

/** A camera worked out for a picture of the layout's size: null for the plain front view. */
export function cameraView(l: Pick<Layout, 'width' | 'height' | 'groundY' | 'camera' | 'frontView'> | null | undefined): CameraView | null {
  const c = cameraOf(l);
  if (!c || !l) return null;
  const W = l.width;
  const { right, down, back } = cameraBasis(c);
  const persp = c.projection === 'perspective';
  const fov = rad(clamp(c.fov, CAMERA_LIMITS.fov.min, CAMERA_LIMITS.fov.max));
  return {
    pos: [c.x, c.y, c.z],
    right,
    down,
    back,
    f: persp ? W / 2 / Math.tan(fov / 2) : null,
    s: persp ? 1 : W / Math.max(1, c.width),
    u0: W / 2 + clamp(c.shiftX ?? 0, -CAMERA_LIMITS.shift, CAMERA_LIMITS.shift) * W,
    v0: l.height / 2 + clamp(c.shiftY ?? 0, -CAMERA_LIMITS.shift, CAMERA_LIMITS.shift) * W
  };
}

/**
 * The picture's point of a yard point: u to the right, v down, and `depth`, how far in front of
 * the camera it is. Points behind the camera, or very close to it, stop growing.
 */
export function viewPoint(v: CameraView, x: number, y: number, z: number): { u: number; v: number; depth: number } {
  const dx = x - v.pos[0];
  const dy = y - v.pos[1];
  const dz = z - v.pos[2];
  const a = dot(v.right, dx, dy, dz);
  const b = dot(v.down, dx, dy, dz);
  const depth = -dot(v.back, dx, dy, dz);
  if (v.f == null) return { u: v.u0 + a * v.s, v: v.v0 + b * v.s, depth };
  const k = v.f / Math.max(v.f * 0.02, depth);
  return { u: v.u0 + a * k, v: v.v0 + b * k, depth };
}

/**
 * The yard point at a spot of the picture, at depth z (from the front wall): where the line of
 * sight through the spot meets the upright plane at that depth. Null when it runs along it.
 */
export function viewRay(v: CameraView, u: number, w: number, z: number): { x: number; y: number; z: number } | null {
  const a = u - v.u0;
  const b = w - v.v0;
  let o: Vec;
  let d: Vec;
  if (v.f == null) {
    o = [0, 1, 2].map((k) => v.pos[k] + (v.right[k] * a + v.down[k] * b) / v.s) as Vec;
    d = [-v.back[0], -v.back[1], -v.back[2]];
  } else {
    o = v.pos;
    d = [0, 1, 2].map((k) => (v.right[k] * a + v.down[k] * b) / v.f! - v.back[k]) as Vec;
  }
  if (Math.abs(d[2]) < 1e-9) return null;
  const s = (z - o[2]) / d[2];
  return { x: o[0] + s * d[0], y: o[1] + s * d[1], z };
}

/** A camera in range, rounded, with what does not count left out. */
export function tidyCamera(c: YardCamera): YardCamera {
  const r = (n: number, k = 1) => Math.round(n * k) / k;
  const out: YardCamera = {
    x: r(c.x),
    y: r(c.y),
    z: r(c.z),
    yaw: r(clamp(c.yaw, -CAMERA_LIMITS.yaw, CAMERA_LIMITS.yaw), 10),
    pitch: r(clamp(c.pitch, CAMERA_LIMITS.pitch.min, CAMERA_LIMITS.pitch.max), 10),
    projection: c.projection,
    fov: r(clamp(c.fov, CAMERA_LIMITS.fov.min, CAMERA_LIMITS.fov.max), 10),
    width: r(Math.max(10, c.width))
  };
  const roll = r(clamp(c.roll ?? 0, -CAMERA_LIMITS.roll, CAMERA_LIMITS.roll), 10);
  if (roll) out.roll = roll;
  const sx = r(clamp(c.shiftX ?? 0, -CAMERA_LIMITS.shift, CAMERA_LIMITS.shift), 1e5);
  const sy = r(clamp(c.shiftY ?? 0, -CAMERA_LIMITS.shift, CAMERA_LIMITS.shift), 1e5);
  if (sx) out.shiftX = sx;
  if (sy) out.shiftY = sy;
  return out;
}

/**
 * The same camera seen the other way (perspective or orthographic), keeping the front wall the
 * size it was in the picture (at the point the camera looks at on it).
 */
export function switchProjection(c: YardCamera, to: CameraProjection, l: Pick<Layout, 'width' | 'height' | 'groundY'>): YardCamera {
  if (c.projection === to) return c;
  const v = cameraView({ ...l, camera: c });
  if (!v) return { ...c, projection: to };
  // How far the front wall is along the line of sight (at least a little).
  const along = Math.abs(v.back[2]) > 1e-6 ? c.z / v.back[2] : c.z;
  const d0 = Math.max(10, along);
  const W = l.width;
  if (to === 'perspective') {
    // The wall's scale: s = f / d0.
    const f = v.s * d0;
    return { ...c, projection: to, fov: Math.round(((2 * Math.atan(W / 2 / f) * 180) / Math.PI) * 10) / 10 };
  }
  return { ...c, projection: to, width: Math.round((W * d0) / v.f!) };
}

/**
 * Stage positions (x, y, z each, layout units) turned into a camera's frame (see cameraBasis)
 * about `pivot` (the middle of the front wall at the ground): x to the right in its picture, y
 * down in it, z toward it. Distances stay as they are. So an effect or a transition that runs
 * left to right runs across the camera's picture.
 */
export function framePositions(P: ArrayLike<number>, b: { right: Vec; down: Vec; back: Vec }, pivot: { x: number; y: number }): Float32Array {
  const out = new Float32Array(P.length);
  for (let k = 0; k < P.length; k += 3) {
    const dx = P[k] - pivot.x;
    const dy = P[k + 1] - pivot.y;
    const dz = P[k + 2];
    out[k] = pivot.x + b.right[0] * dx + b.right[1] * dy + b.right[2] * dz;
    out[k + 1] = pivot.y + b.down[0] * dx + b.down[1] * dy + b.down[2] * dz;
    out[k + 2] = b.back[0] * dx + b.back[1] * dy + b.back[2] * dz;
  }
  return out;
}

/** A stage's LED positions in its camera's frame (see framePositions), or as they are without one. */
export function stageFrame(stage: { positions3: Float32Array; width: number; groundY: number; camera?: YardCamera }): Float32Array {
  return stage.camera ? framePositions(stage.positions3, cameraBasis(stage.camera), { x: stage.width / 2, y: stage.groundY }) : stage.positions3;
}
