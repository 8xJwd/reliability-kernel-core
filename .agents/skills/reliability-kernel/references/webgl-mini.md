# Minimal Verified WebGL Starter (0 Dependencies, 0 CDN)

Use this compact starter whenever generating pure-WebGL 3D HTML (`~420-520` lines total). It prevents the two most common silent WebGL failures (`0` GL errors, empty frame): transposed column-major matrix multiplication and scalar-interleaved VBO stride bugs.

```js
// 1. Context + CSS sky gradient backdrop (no separate sky-quad program needed)
//    Style #wrap with linear-gradient sky per preset; keep canvas {background:transparent}
const gl = canvas.getContext('webgl2', {alpha: true, antialias: true, preserveDrawingBuffer: true})
        || canvas.getContext('webgl',  {alpha: true, antialias: true, preserveDrawingBuffer: true});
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
  return o; // keep n >= 0.5, f = Math.max(400, camDist * 3.5) so far plane never clips the landmark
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
```

## Key 3D Scene Invariants
- **ONE single shader program** (`aPos`, `aNrm`, `aCol`, `uMVP`, `uModel`, `uCam`, `uSunDir`, `uSunCol`, `uSkyAmb`, `uGndAmb`, `uFogCol`, `uTime`, `uIsWater`, `uAlpha`, `uWindowGlow`). Match every `gl.uniform*` to its GLSL type (`vec3` -> `uniform3fv`, `float` -> `uniform1f`).
- **TWO separate `Mesh` objects**: `sceneMesh` (ONLY solid architecture/island/trees/bridges — **NEVER** put any wide seabed/horizon slab into `sceneMesh`, so bounding-box `radius` stays tight around the landmark) and `waterMesh` (wide vivid coastal blue-teal water plane `[0.10, 0.36, 0.58]` at `y = 0.0`, `>= 3x` island width, so warm sunlight/fog never turns water dull olive/grey). Raise islands/terraces/piers cleanly above water (`y > waterY + 0.15`). Never slice one shared index array by offset.
- **Multiplicative shading + selective emissive**: `vec3 lit = vC * (mix(uGndAmb, uSkyAmb, 0.5 + 0.5*N.y) + uSunCol * abs(dot(N, L)) * 0.78);`. Add gentle wave-normal shimmer + Blinn-Phong specular ONLY when `uIsWater > 0.5`. Add warm glow ONLY on bright yellow/orange window/lantern colors (`step(0.92, vC.r) * step(0.75, vC.g) * uWindowGlow`). Clamp atmospheric fog `<= 0.28`.
- **Translucent beams/glows**: `gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA); gl.depthMask(false);` with `uAlpha = 0.22`, then restore `uAlpha = 1.0`, `gl.depthMask(true)`, `gl.disable(gl.BLEND)`. Keep rotating light beams **horizontal or gently angled (`dy` in `-0.05..0.05`)**, never pointing straight up.
- **Exposure, ripples & scope safety**: Keep water ripples subtle (`0.025`, low spatial frequency) and cap wall/roof albedo `<= 0.86`, `sunCol <= 1.05` so building facades never over-expose. Declare helper closures (`rot`, etc.) at function scope, NEVER inside a `for` block if used after the loop.
- **Heroic bounding-box auto-framing**: Track `min/max` strictly on `sceneMesh` (excluding `waterMesh`/seabed); set `target = [cx, minY + (maxY - minY) * 0.44, cz]`, `dist = (radius / Math.sin(fov * 0.5)) * 1.12`. Single-row bottom HUD (`flex-wrap: nowrap` at `>= 700px`), subtle top-right orbit hint.
