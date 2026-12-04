import { describe, expect, it } from 'vitest';
import { cameraOf, legacyCamera, plainCamera, switchProjection, tidyCamera, type YardCamera } from '../../shared/camera.ts';
import { sampleLayout, type FrontView, type Layout } from '../../shared/layout.ts';
import { frontCamera, isometricLayout, project, unproject } from '../../web/src/yard/frontCamera.ts';
import { fromView, LayoutInView, toView, viewPositions } from '../../web/src/yard/views.ts';
import { layoutSchema } from '../src/layoutStore.ts';

const base = sampleLayout();
const ground = base.groundY ?? base.height;
const W = base.width;
const withCam = (camera?: YardCamera): Layout => ({ ...base, camera });
/** A camera in the street, 15 m from the front wall at eye height, looking straight at the house. */
const street = (patch: Partial<YardCamera> = {}): YardCamera => ({ ...plainCamera(base, 136, 1200), ...patch });

/** What the old front view angle showed (before the camera): turned about the middle of the front wall at the ground. */
function oldProject(v: FrontView, x: number, y: number, z: number) {
  const t = ((v.yaw ?? 0) * Math.PI) / 180;
  const p = ((v.pitch ?? 0) * Math.PI) / 180;
  const back = [Math.sin(t) * Math.cos(p), -Math.sin(p), Math.cos(t) * Math.cos(p)];
  const right = [Math.cos(t), 0, -Math.sin(t)];
  const down = [Math.sin(t) * Math.sin(p), Math.cos(p), Math.cos(t) * Math.sin(p)];
  const d = [x - W / 2, y - ground, z];
  const dot = (a: number[]) => a[0] * d[0] + a[1] * d[1] + a[2] * d[2];
  const k = v.distance ? v.distance / Math.max(v.distance * 0.05, v.distance - dot(back)) : 1;
  return { u: W / 2 + (v.shift ?? 0) + dot(right) * k, v: ground + dot(down) * k };
}

const points = [
  { x: 220, y: 470, z: -800 },
  { x: 560, y: 470, z: 0 },
  { x: 800, y: 250, z: 0 },
  { x: 1240, y: 760, z: 80 }
];

describe('the front view through the camera', () => {
  it('is the plain front view without a camera, and with an isometric one straight on', () => {
    expect(frontCamera(withCam())).toBeNull();
    const p = { x: 300, y: 500, z: 120 };
    expect(toView(p, 'front', 0, null)).toEqual({ u: 300, v: 500 });
    const cam = frontCamera(withCam(street()))!;
    for (const q of [p, ...points]) {
      const at = project(cam, q.x, q.y, q.z);
      expect(at.u).toBeCloseTo(q.x, 6);
      expect(at.v).toBeCloseTo(q.y, 6);
    }
  });

  it('sees exactly what the old front view angle saw', () => {
    for (const v of [{ yaw: 30 }, { yaw: -25, pitch: 20 }, { yaw: 15, pitch: 10, distance: 900 }, { distance: 800, shift: -150 }, { yaw: 30, pitch: 10, distance: 900, shift: 120 }] satisfies FrontView[]) {
      const cam = frontCamera({ ...base, frontView: v })!;
      for (const q of points) {
        const want = oldProject(v, q.x, q.y, q.z);
        const got = project(cam, q.x, q.y, q.z);
        expect(got.u).toBeCloseTo(want.u, 2);
        expect(got.v).toBeCloseTo(want.v, 2);
      }
    }
    expect(legacyCamera({}, base)).toBeNull();
    expect(cameraOf({ ...base, frontView: { distance: 900 } })?.projection).toBe('perspective');
    expect(cameraOf({ ...base, frontView: { yaw: 20 } })?.projection).toBe('orthographic');
  });

  it('in perspective, makes nearer things bigger; isometric, keeps sizes', () => {
    const persp = frontCamera(withCam(street({ projection: 'perspective', fov: 60 })))!;
    const iso = frontCamera(withCam(street()))!;
    const width = (cam: NonNullable<ReturnType<typeof frontCamera>>, z: number) => project(cam, 900, 400, z).u - project(cam, 700, 400, z).u;
    expect(width(persp, 300)).toBeGreaterThan(width(persp, 0) * 1.2);
    expect(width(persp, -600)).toBeLessThan(width(persp, 0) * 0.8);
    expect(width(iso, 300)).toBeCloseTo(width(iso, -600), 6);
  });

  it('turns: seen from the right, a tree out toward the street shows to the left of the wall behind it', () => {
    const cam = frontCamera(withCam(street({ yaw: 30 })))!;
    expect(project(cam, W / 2, ground, 200).u).toBeLessThan(project(cam, W / 2, ground, 0).u);
    // Rolled, a level line tips in the picture.
    const rolled = frontCamera(withCam(street({ roll: 10 })))!;
    expect(Math.abs(project(rolled, 900, 400, 0).v - project(rolled, 700, 400, 0).v)).toBeGreaterThan(20);
  });

  it('shifts the yard across the picture without changing its perspective', () => {
    const c = street({ projection: 'perspective', fov: 50, yaw: 20, pitch: 8 });
    const cam = frontCamera(withCam(c))!;
    const moved = frontCamera(withCam({ ...c, shiftX: (c.shiftX ?? 0) - 0.1, shiftY: (c.shiftY ?? 0) + 0.05 }))!;
    for (const q of points) {
      const a = project(cam, q.x, q.y, q.z);
      const b = project(moved, q.x, q.y, q.z);
      expect(b.u - a.u).toBeCloseTo(-0.1 * W, 6);
      expect(b.v - a.v).toBeCloseTo(0.05 * W, 6);
    }
  });

  it('switches between perspective and isometric keeping the front wall its size', () => {
    const c = street();
    const persp = switchProjection(c, 'perspective', base);
    const a = frontCamera(withCam(c))!;
    const b = frontCamera(withCam(persp))!;
    const span = (cam: typeof a) => project(cam, 1000, ground - 100, 0).u - project(cam, 600, ground - 100, 0).u;
    expect(span(b) / span(a)).toBeCloseTo(1, 1);
    expect(switchProjection(persp, 'orthographic', base).width).toBeCloseTo(c.width, -1);
  });

  it('finds the point at a spot back at the depth it had', () => {
    for (const c of [street({ yaw: 40 }), street({ yaw: -25, pitch: 20 }), street({ projection: 'perspective', fov: 70, yaw: 15, pitch: 10, roll: 5, shiftX: 0.1 })]) {
      const cam = frontCamera(withCam(c))!;
      for (const p of points) {
        const at = project(cam, p.x, p.y, p.z);
        const back = unproject(cam, at.u, at.v, p.z);
        expect(back.x).toBeCloseTo(p.x, 3);
        expect(back.y).toBeCloseTo(p.y, 3);
        expect(back.z).toBe(p.z);
      }
    }
  });

  it('moves, places and draws objects through the camera', () => {
    const l = withCam(street({ projection: 'perspective', fov: 55, yaw: 35, pitch: 15 }));
    const cam = frontCamera(l);
    const view = new LayoutInView(l, 'front', 0);
    const pts = [
      { x: 400, y: 500, z: 60 },
      { x: 700, y: 520, z: -40 }
    ];
    const moved = view.moved(pts, 25, -10);
    moved.forEach((q, i) => {
      expect(q.z).toBe(pts[i].z);
      const a = view.at(pts[i]);
      const b = view.at(q);
      expect(b.u - a.u).toBeCloseTo(25, 1);
      expect(b.v - a.v).toBeCloseTo(-10, 1);
    });
    const placed = fromView({ u: 800, v: 400 }, 'front', 0, { x: 0, y: 0, z: 120 }, cam);
    expect(placed.z).toBe(120);
    const seen = toView(placed, 'front', 0, cam);
    expect(seen.u).toBeCloseTo(800, 1);
    expect(seen.v).toBeCloseTo(400, 1);
    const pos = viewPositions(Float32Array.from([placed.x, placed.y, placed.z]), 'front', 0, cam);
    expect(pos[0]).toBeCloseTo(800, 0);
    expect(pos[1]).toBeCloseTo(400, 0);
    // The top view does not turn.
    expect(toView({ x: 10, y: 20, z: 30 }, 'top', -100, cam)).toEqual({ u: 10, v: 130 });
  });
});

describe('saving the camera', () => {
  it('keeps it with the layout, within its limits, and turns an old front view angle into one', () => {
    const c = tidyCamera(street({ projection: 'perspective', fov: 48, yaw: -30, pitch: 12, roll: 3, shiftX: -0.15 }));
    const saved = layoutSchema.safeParse(withCam(c));
    expect(saved.success && saved.data.camera).toEqual(c);
    expect(layoutSchema.safeParse(withCam({ ...c, yaw: 120 })).success).toBe(false);
    expect(layoutSchema.safeParse(withCam({ ...c, fov: 1 })).success).toBe(false);
    expect(layoutSchema.safeParse(withCam({ ...c, projection: 'fisheye' as 'perspective' })).success).toBe(false);
    const old = layoutSchema.safeParse({ ...base, frontView: { yaw: -30, distance: 900, shift: -240 } });
    expect(old.success).toBe(true);
    if (!old.success) return;
    expect(old.data.frontView).toBeUndefined();
    expect(old.data.camera).toMatchObject({ yaw: -30, projection: 'perspective', shiftX: -240 / W });
  });
});

describe("a game's screen", () => {
  it('sees the yard isometric, aimed as the camera is, without the picture of the house', () => {
    const cam = street({ projection: 'perspective', fov: 60, yaw: 20, pitch: 10 });
    const l = isometricLayout({ ...withCam(cam), background: 'data:image/png;base64,AAAA' });
    expect(l.camera).toMatchObject({ projection: 'orthographic', yaw: 20, pitch: 10, x: cam.x, y: cam.y, z: cam.z });
    expect(l.background).toBeNull();
    // No perspective: a point keeps its place across the picture however far back it is.
    const v = frontCamera(l)!;
    const near = project(v, 560, 470, 0);
    const far = project(v, 560, 470, -800);
    const along = project(v, 560, 470, -400);
    expect(along.u).toBeCloseTo((near.u + far.u) / 2, 6);
  });

  it('reads an old front view angle as a camera, and leaves a layout already isometric or without one as it is', () => {
    const old = isometricLayout({ ...base, frontView: { yaw: 15, pitch: 5, distance: 1500 } });
    expect(old.camera?.projection).toBe('orthographic');
    expect(old.frontView).toBeUndefined();
    const iso = withCam(street());
    expect(isometricLayout(iso)).toBe(iso);
    expect(isometricLayout(base)).toBe(base);
  });
});
