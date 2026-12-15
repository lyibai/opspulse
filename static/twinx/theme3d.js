/* Light-glass / dark theme for a twin 3D scene, applied in place (no rebuild, no flicker).
 * Dark is the design original; light: pale blue-grey background and fog, brighter ambient light, materials pulled
 * towards a matt off-white (roughness .75 / metalness .1), additive glows turned into plain thin colour. */
import { THEME } from './runtime.js';

export function applyTheme3D({ THREE, scene, renderer }) {
  const light = document.documentElement.dataset.theme === 'light' || THEME === 'light';
  const ud = scene.userData;
  if (!ud.theme0) ud.theme0 = { bg: scene.background ? scene.background.clone() : null, fog: scene.fog ? scene.fog.color.clone() : null,
    density: scene.fog && scene.fog.density, exp: renderer.toneMappingExposure };
  const t0 = ud.theme0;
  if (light) {
    scene.background = new THREE.Color(0xeaf1f8);
    if (scene.fog) { scene.fog.color.set(0xeaf1f8); if (t0.density) scene.fog.density = t0.density * 0.55; }
    renderer.toneMappingExposure = Math.min(1.0, t0.exp || 1);
  } else {
    if (t0.bg) scene.background = t0.bg.clone();
    if (scene.fog && t0.fog) { scene.fog.color.copy(t0.fog); if (t0.density) scene.fog.density = t0.density; }
    renderer.toneMappingExposure = t0.exp;
  }
  const pale = new THREE.Color(0xdfe7ee);
  const seen = new Set();
  scene.traverse((o) => {
    if (o.isAmbientLight || o.isHemisphereLight) {
      if (o.userData.i0 == null) o.userData.i0 = o.intensity;
      o.intensity = o.userData.i0 * (light ? 1.6 : 1);
    }
    const mats = o.material ? (Array.isArray(o.material) ? o.material : [o.material]) : [];
    mats.forEach((m) => {
      if (!m || seen.has(m)) return;
      seen.add(m);
      const u = m.userData;
      if (!u.t0) u.t0 = { color: m.color ? m.color.clone() : null, rough: m.roughness, metal: m.metalness, blend: m.blending, op: m.opacity,
        emi: m.emissiveIntensity, emiColor: m.emissive ? m.emissive.clone() : null, emiMap: m.emissiveMap || null };
      const s = u.t0;
      if (light) {
        if (m.isMeshStandardMaterial && m.map && m.map.image && m.map.image.getContext) {
          /* procedural dark textures (floors): an inverted copy reads as light tiles with darker joints */
          if (!u.lightMap) {
            const src = m.map.image, c = document.createElement('canvas');
            c.width = src.width; c.height = src.height;
            const g = c.getContext('2d');
            g.filter = 'invert(1) hue-rotate(180deg) saturate(.55) brightness(1.02) contrast(.9)';
            g.drawImage(src, 0, 0);
            const t = new THREE.CanvasTexture(c);
            t.wrapS = m.map.wrapS; t.wrapT = m.map.wrapT; t.repeat.copy(m.map.repeat); t.anisotropy = m.map.anisotropy;
            t.colorSpace = m.map.colorSpace;
            u.lightMap = t; u.darkMap = m.map;
          }
          m.map = u.lightMap; m.roughness = 0.82; m.metalness = 0.05;
        }
        if (m.isMeshStandardMaterial && s.color && !m.map) {
          m.color.copy(s.color).lerp(pale, 0.6);
          m.roughness = 0.75; m.metalness = 0.1;
          if (m.emissiveIntensity != null) m.emissiveIntensity = (s.emi || 0) * 0.35;
        }
        if (s.blend === THREE.AdditiveBlending) { m.blending = THREE.NormalBlending; m.opacity = Math.min(1, s.op * 0.7); }
        if ((m.isLineBasicMaterial || m.isMeshBasicMaterial) && s.color && !m.map && s.blend !== THREE.AdditiveBlending) {
          /* cyan outlines stay cyan, a little deeper so they read on white */
          const hsl = {}; s.color.getHSL(hsl);
          if (hsl.s > 0.4) m.color.copy(s.color).offsetHSL(0, 0.05, -0.12);
        }
      } else {
        if (u.darkMap) m.map = u.darkMap;
        if (s.color && m.color) m.color.copy(s.color);
        if (s.rough != null) m.roughness = s.rough;
        if (s.metal != null) m.metalness = s.metal;
        if (s.emi != null) m.emissiveIntensity = s.emi;
        if (s.emiColor && m.emissive) m.emissive.copy(s.emiColor);
        if (m.isMeshStandardMaterial) m.emissiveMap = s.emiMap;
        m.blending = s.blend; m.opacity = s.op;
      }
      m.needsUpdate = true;
    });
  });
}
