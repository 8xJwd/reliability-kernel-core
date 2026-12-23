# Minimal Verified WebGL Starter (0 Dependencies, 0 CDN)

Use this compact starter whenever generating pure-WebGL 3D HTML (`~440-540` lines total). It prevents silent WebGL failures (`0` GL errors, empty frame) and produces photographic lighting, seamless horizon-blended reflective water, and heroic 3/4 framing.

```js
// 1. HiDPI context + cohesive CSS sky backdrop matching uHorizonCol (zero horizon seam)
//    Golden Hour / Sunset (default):
//      background: radial-gradient(circle at 72% 52%, rgba(255,222,165,0.55) 0%, rgba(255,180,105,0.18) 24%, transparent 52%),
//                  linear-gradient(180deg, #101f3d 0%, #2f466e 28%, #8f6370 54%, #df9b66 76%, #f0be86 100%);
//      uHorizonCol=[0.94,0.75,0.53], uSunCol=[1.04,0.84,0.60], uSkyAmb=[0.46,0.52,0.68], uGndAmb=[0.24,0.22,0.26]
//    Day: #2563a8 -> #7bb3de -> #c4ddf0 (uHorizonCol=[0.77,0.87,0.94])
//    Night / Twilight: #060b18 -> #121e38 -> #24324d (uHorizonCol=[0.14,0.20,0.30], uWindowGlow=1.15)
//    Keep canvas { background: transparent }.
const gl = canvas.getContext('webgl2', {alpha: true, antialias: true, preserveDrawingBuffer: true})
        || canvas.getContext('webgl',  {alpha: true, antialias: true, preserveDrawingBuffer: true});
function resize() {
  const r = canvas.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = Math.max(1, Math.round(r.width * dpr));
  canvas.height = Math.max(1, Math.round(r.height * dpr));
  gl.viewport(0, 0, canvas.width, canvas.height);
}
gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.disable(gl.CULL_FACE);
gl.clearColor(0, 0, 0, 0);

// 2. Column-major matrix math (verified: out = a * b)
const mat4Ident = () => new Float32Array([1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1]);
const mat4Mul = (a, b) => {
  const o = new Float32Array(16);
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++)
    o[c*4+r] = a[r]*b[c*4] + a[4+r]*b[c*4+1] + a[8+r]*b[c*4+2] + a[12+r]*b[c*4+3];
  return o;
};
const perspective = (fov, asp, n, f) => {
  const t = 1 / Math.tan(fov / 2), o = new Float32Array(16);
  o[0] = t / asp; o[5] = t; o[10] = (f + n) / (n - f); o[11] = -1; o[14] = (2*f*n) / (n - f);
  return o; // keep n >= 0.5, f = Math.max(600, camDist * 4.5) so far plane never clips the landmark
};
const lookAt = (e, c, u) => {
  let zx=e[0]-c[0], zy=e[1]-c[1], zz=e[2]-c[2], l=Math.hypot(zx,zy,zz)||1; zx/=l; zy/=l; zz/=l;
  let xx=u[1]*zz-u[2]*zy, xy=u[2]*zx-u[0]*zz, xz=u[0]*zy-u[1]*zx; l=Math.hypot(xx,xy,xz)||1; xx/=l; xy/=l; xz/=l;
  const yx=zy*xz-zz*xy, yy=zz*xx-zx*xz, yz=zx*xy-zy*xx;
  return new Float32Array([xx,yx,zx,0, xy,yy,zy,0, xz,yz,zz,0,
    -(xx*e[0]+xy*e[1]+xz*e[2]), -(yx*e[0]+yy*e[1]+yz*e[2]), -(zx*e[0]+zy*e[1]+zz*e[2]), 1]);
};

// 3. Separate non-interleaved VBOs (vboP, vboN, vboC with stride=0 — zero stride bugs)
function uploadMesh(m) {
  const mk = (t, data) => { const b = gl.createBuffer(); gl.bindBuffer(t, b); gl.bufferData(t, data, gl.STATIC_DRAW); return b; };
  return {
    vboP: mk(gl.ARRAY_BUFFER, new Float32Array(m.p)),
    vboN: mk(gl.ARRAY_BUFFER, new Float32Array(m.n)),
    vboC: mk(gl.ARRAY_BUFFER, new Float32Array(m.c)),
    ibo:  mk(gl.ELEMENT_ARRAY_BUFFER, new Uint16Array(m.i)),
    count: m.i.length,
  };
}
function bindMesh(prog, g) {
  for (const [name, buf] of [['aPos', g.vboP], ['aNrm', g.vboN], ['aCol', g.vboC]]) {
    const loc = gl.getAttribLocation(prog, name);
    if (loc >= 0) { gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, 3, gl.FLOAT, false, 0, 0); }
  }
  gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, g.ibo);
}

// 4. Photographic single-program fragment shader (directional shadows + Fresnel water + seamless horizon fade)
const FS = `precision highp float;
varying vec3 vW, vN, vC;
uniform vec3 uCam, uSunDir, uSunCol, uSkyAmb, uGndAmb, uHorizonCol;
uniform float uTime, uIsWater, uWaterFade, uFogStart, uFogSpan, uAlpha, uWindowGlow;
void main() {
  vec3 N = normalize(vN); if (!gl_FrontFacing) N = -N;
  vec3 L = normalize(uSunDir);
  vec3 V = normalize(uCam - vW);
  float dist = length(uCam - vW);
  vec3 lit;
  if (uIsWater > 0.5) {
    float wx = sin(vW.x * 0.42 + uTime * 1.1) * 0.022 + cos(vW.z * 0.61 - uTime * 0.85) * 0.016;
    float wz = cos(vW.x * 0.37 - uTime * 0.95) * 0.020 + sin(vW.z * 0.53 + uTime * 1.25) * 0.016;
    vec3 wn = normalize(vec3(wx, 1.0, wz));
    float fres = pow(1.0 - max(dot(wn, V), 0.0), 3.2);
    vec3 deepWater = vec3(0.07, 0.26, 0.42);
    lit = mix(deepWater, uHorizonCol, clamp(fres * 0.78 + 0.08, 0.0, 1.0));
    vec3 H = normalize(L + V);
    float specTight = pow(max(dot(wn, H), 0.0), 72.0) * 0.95;
    float specSoft  = pow(max(dot(wn, H), 0.0), 16.0) * 0.22;
    lit += uSunCol * (specTight + specSoft);
    float wFade = smoothstep(uWaterFade * 0.38, uWaterFade, length(vW.xz - uCam.xz));
    lit = mix(lit, uHorizonCol, wFade);
  } else {
    float key = max(dot(N, L), 0.0) * 0.88;
    float rim = pow(1.0 - max(dot(N, V), 0.0), 3.0) * 0.14;
    float contactAO = smoothstep(-0.3, 1.8, vW.y) * 0.14 + 0.86;
    vec3 amb = mix(uGndAmb, uSkyAmb, 0.5 + 0.5 * N.y);
    lit = vC * (amb + uSunCol * (key + rim)) * contactAO;
    float winMask = step(0.92, vC.r) * step(0.75, vC.g);
    lit += vec3(1.0, 0.78, 0.36) * (winMask * uWindowGlow * 0.65);
    float fog = clamp((dist - uFogStart) / max(1.0, uFogSpan), 0.0, 0.16);
    lit = mix(lit, uHorizonCol, fog);
  }
  gl_FragColor = vec4(lit, uAlpha);
}`;
```

## Key 3D Scene & Composition Invariants
- **ONE single shader program** using the uniforms above. Match every `gl.uniform*` to its GLSL type (`vec3` -> `uniform3fv`, `float` -> `uniform1f`).
- **TWO separate `Mesh` objects**:
  - `sceneMesh`: ONLY solid architecture/island/gardens/bridges/piers/trees/lanterns — **NEVER** include any seabed/horizon slab, so bounding-box `radius` stays tight around the landmark. Raise islands/terraces/piers cleanly above water (`y >= 0.25`).
  - `waterMesh`: **large circular disc (`radius = 240`, 48 segments)** at `y = 0.0` (NEVER a small square cutting the horizon) with `uWaterFade = 210.0` so its outer edge melts invisibly into `uHorizonCol`. Never slice one shared index array by offset.
- **Heroic 3/4 framing**: Track `min/max` strictly on `sceneMesh` (excluding `waterMesh`); set `fov = 40 * Math.PI / 180`, `yaw = 0.56`, `pitch = 0.27`, `target = [cx, minY + (maxY - minY) * 0.47, cz]`, and `dist = Math.max((radius / Math.sin(fov * 0.5)) * 0.92, (maxY - minY) * 0.68 / Math.tan(fov * 0.5))`. Keeps tall spires cleanly uncropped (`>= 18%` sky margin) while landmarks fill `55%-70%` of the frame.
- **Foreground showcase composition**: Place signature foreground features (bridges, piers, parterre gardens, stone lanterns, entry stairways) on the **camera-facing front (`+z` / `+x`) spanning visibly over open reflective water**, never hidden behind the main structure from the default hero camera.
- **Translucent beams/glows**: `gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA); gl.depthMask(false);` with `uAlpha = 0.22`, then restore `uAlpha = 1.0`, `gl.depthMask(true)`, `gl.disable(gl.BLEND)`. Keep rotating light beams **horizontal or gently angled (`dy` in `-0.05..0.05`)**, never pointing straight up.
- **Exposure & scope safety**: Cap wall/roof albedo `<= 0.85`, `sunCol <= 1.05`, and set `uFogStart = Math.max(80, camDist * 1.4)`, `uFogSpan = Math.max(180, camDist * 2.5)`. Declare helper closures (`rot`, etc.) at function scope, NEVER inside a `for` block if used after the loop.
- **HUD**: Single-row bottom control bar (`flex-wrap: nowrap` at `>= 700px`), subtle top-right orbit hint.
