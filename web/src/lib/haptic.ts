// A short buzz under the finger, on phones that can give one.
//
// Android: navigator.vibrate. iPhone: Safari has no vibrate, but since iOS 18 a switch
// (<input type="checkbox" switch>) gives the system's light tick when it flips, also when its
// label is clicked from a script, as long as a tap is still going on (user activation). A finger
// that lands on the screen gives no user activation until it lifts, so a tick asked for on the
// way down is given when the finger lifts.

let label: HTMLLabelElement | null = null;
let waiting = false;

function iosSwitch(): HTMLLabelElement {
  if (label?.isConnected) return label;
  label = document.createElement('label');
  label.ariaHidden = 'true';
  label.style.cssText = 'position:fixed;left:-100px;top:0;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none';
  const input = document.createElement('input');
  input.type = 'checkbox';
  input.setAttribute('switch', '');
  input.tabIndex = -1;
  label.append(input);
  document.body.append(label);
  return label;
}

const ios = typeof navigator !== 'undefined' && (/iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1));

/** A light tick (Android: `ms` of vibration). */
export function haptic(ms = 12) {
  if (typeof navigator === 'undefined') return;
  if (navigator.vibrate) {
    navigator.vibrate(ms);
    return;
  }
  if (!ios) return;
  if (navigator.userActivation?.isActive ?? true) {
    iosSwitch().click();
    return;
  }
  // The finger is still down: tick when it lifts.
  if (waiting) return;
  waiting = true;
  const done = () => {
    waiting = false;
    window.removeEventListener('pointerup', done, true);
    window.removeEventListener('pointercancel', cancel, true);
    iosSwitch().click();
  };
  const cancel = () => {
    waiting = false;
    window.removeEventListener('pointerup', done, true);
    window.removeEventListener('pointercancel', cancel, true);
  };
  window.addEventListener('pointerup', done, true);
  window.addEventListener('pointercancel', cancel, true);
}
