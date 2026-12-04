// The front view through the yard's camera (Layout.camera, see shared/camera.ts): the yard as the
// camera sees it, under the picture of the house, which stays as it is. Without a camera it is
// the plain front view: x across, y down.
import { cameraOf, cameraView, switchProjection, viewPoint, viewRay, type CameraView } from '../../../shared/camera.ts';
import type { Layout, Point3 } from '../../../shared/layout.ts';

/** The front view's camera, worked out (see CameraView). */
export type FrontCam = CameraView;

/** The front view's camera, or null for the plain front view. */
export function frontCamera(layout: Pick<Layout, 'width' | 'height' | 'groundY' | 'camera' | 'frontView'> | null | undefined): FrontCam | null {
  return cameraView(layout);
}

/** Where a point of the yard is in the front view (u to the right, v down). */
export function project(cam: FrontCam, x: number, y: number, z: number): { u: number; v: number } {
  const p = viewPoint(cam, x, y, z);
  return { u: p.u, v: p.v };
}

/** LED positions (x, y, z each) in the front view: u, v each. */
export function projectAll(cam: FrontCam, positions3: Float32Array): Float32Array {
  const n = positions3.length / 3;
  const out = new Float32Array(n * 2);
  for (let i = 0; i < n; i++) {
    const p = viewPoint(cam, positions3[i * 3], positions3[i * 3 + 1], positions3[i * 3 + 2]);
    out[i * 2] = p.u;
    out[i * 2 + 1] = p.v;
  }
  return out;
}

/**
 * The point of the yard at a spot of the front view, at depth z: where the line of sight
 * through the spot meets the upright plane at that depth. So a point dragged in the view keeps
 * its depth, as in the plain front view. (The camera never looks along the front wall, see
 * CAMERA_LIMITS; if it did, the point would stay at the spot's place on the wall.)
 */
export function unproject(cam: FrontCam, u: number, v: number, z: number): Point3 {
  return viewRay(cam, u, v, z) ?? { x: u, y: v, z };
}

/** The direction across the screen, in the ground plane (x, z): to draw a tree's outline as seen from the camera. */
export const acrossOf = (cam: FrontCam) => ({ x: cam.right[0], z: cam.right[2] });

/**
 * The layout as a game's screen shows it: through the same camera, aimed the same way, but
 * isometric (no perspective), so the roof shows at its real size, straight on, however far up
 * and back it is. The picture of the house, taken in perspective, would no longer line up with
 * the lights, so it is left out. Without a camera, or with an isometric one, it is the layout as it is.
 */
export function isometricLayout(layout: Layout): Layout {
  const cam = cameraOf(layout);
  if (!cam || cam.projection === 'orthographic') return layout;
  return { ...layout, camera: switchProjection(cam, 'orthographic', layout), frontView: undefined, background: null };
}
