#version 400
precision highp float;

in vec3 quadPosition;
in vec4 eyePosition;
in vec3 fColor;
in float radius;

uniform float opacity;

out vec4 outColor;

void main()
{
  vec3 N;
  float depth;

  if (cameraParams.w > 0.5) {
    // Orthographic: the view rays are parallel to -z.
    // Figure out if we are inside our sphere.
    vec2 v_texCoord = quadPosition.xy;
    float zz = 1.0 - v_texCoord.x * v_texCoord.x - v_texCoord.y * v_texCoord.y;
    if (zz <= 0.0)
      discard;

    N = vec3(v_texCoord, sqrt(zz));

    // determine fragment depth
    vec4 pos = eyePosition;
    pos.z += N.z * radius; // The radius is 1.0
    pos = projection * pos;
    depth = (pos.z / pos.w + 1.0) / 2.0;
  } else {
    // Perspective: intersect the ray from the eye (the origin) through this
    // fragment with the sphere.
    // The ray is p * t. Its closest approach to the center is at t0, and the
    // squared distance there is found without subtracting two large squares.
    vec3 p = quadPosition;
    float a = dot(p, p);
    if (!(a > 1.0e-20))
      discard;
    float invA = 1.0 / a;
    float t0 = dot(p, eyePosition.xyz) * invA;
    vec3 q = eyePosition.xyz - t0 * p;
    float disc = radius * radius - dot(q, q);
    if (!(disc > 0.0))
      discard;
    float t = t0 - sqrt(disc * invA);
    vec3 hit = p * t;
    // radius > 0: the vertex shader collapses spheres without one.
    N = (hit - eyePosition.xyz) / radius;

    // A hit behind the eye has w <= 0 and is dropped by the guard below.
    vec4 pos = projection * vec4(hit, 1.0);
    if (!(pos.w > 0.0))
      discard;
    depth = (pos.z / pos.w + 1.0) / 2.0;
  }

  vec3 L = normalize(vec3(0, 1, 1));
  vec3 E = vec3(0, 0, 1);
  vec3 H = normalize(L + E);
  float df = max(0.0, dot(N, L)); // cos_alpha
  float sf = max(0.0, dot(N, H)); // cos_beta
  vec3 ambient = 0.4 * fColor;
  vec3 diffuse = 0.55 * fColor;
  vec3 specular = 0.5 * (vec3(1, 1, 1) - fColor);
  vec3 color = ambient + df * diffuse + pow(sf, 20.0) * specular;
  outColor = vec4(color, opacity);
  gl_FragDepth = depth;
}
