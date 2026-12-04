#version 400
precision highp float;
// One instance per sphere: the quad corner comes from gl_VertexID.
in vec3 center;
in float sphereRadius;
in vec3 color;
// Where this corner is on the sphere's quad. Orthographic: the unit-circle
// coordinate in xy (z unused). Perspective: the corner's view-space position,
// on the plane through the sphere center.
out vec3 quadPosition;
out vec3 fColor;
out vec4 eyePosition;
out float radius;

void main()
{
  // Corners 0..3 are (-1,-1), (-1,1), (1,-1), (1,1): a triangle strip.
  vec2 corner = vec2((gl_VertexID & 2) != 0 ? 1.0 : -1.0,
                     (gl_VertexID & 1) != 0 ? 1.0 : -1.0);
  vec2 texCoordinate = corner * sphereRadius;

  radius = abs(texCoordinate.x);
  fColor = color;
  gl_Position = modelView * vec4(center, 1.0);
  eyePosition = gl_Position;

  if (!(radius > 0.0)) {
    // A degenerate sphere draws nothing. Collapse the vertex rather than
    // divide by zero.
    quadPosition = vec3(0.0);
    gl_Position.w = 0.0;
    return;
  }
  quadPosition = vec3(texCoordinate / radius, 0.0);

  // Test if the closest point on the sphere would be clipped.
  vec4 clipTestNear = eyePosition;
  clipTestNear.z += radius;
  clipTestNear = projection * clipTestNear;
  if (clipTestNear.z > -clipTestNear.w) {
    if (cameraParams.w > 0.5) {
      // Orthographic: parallel view rays, so the silhouette is the circle
      // itself and the quad is the circle's bounding square.
      gl_Position.xy += texCoordinate;
      gl_Position = projection * gl_Position;
    } else {
      // Perspective: the silhouette is where the cone of rays tangent to the
      // sphere meets the plane z = center.z. The cone's extent in x is set
      // by the two tangent planes that contain the eye and the y axis (and
      // likewise for y), which gives the bounding box of that ellipse:
      //   middle    = center.xy * z^2 / (z^2 - r^2)
      //   half size = |z| * r * sqrt(c.x^2 + z^2 - r^2) / (z^2 - r^2)
      // A sphere whose front reaches the eye plane (z^2 - r^2 ~ 0) would
      // need an unbounded quad; the near-plane test above has normally
      // removed it already, and anything left is collapsed.
      vec3 c = eyePosition.xyz;
      float z2 = c.z * c.z;
      float r2 = radius * radius;
      float dz = z2 - r2;
      if (!(dz > 1.0e-4 * r2)) {
        gl_Position.w = 0.0;
        return;
      }
      float invDz = 1.0 / dz;
      vec2 halfSize = abs(c.z) * radius *
                      sqrt(max(c.xy * c.xy + vec2(z2 - r2), vec2(0.0))) * invDz;
      vec2 middle = c.xy * z2 * invDz;
      // A small margin so rounding never trims the silhouette.
      vec3 p = vec3(middle + corner * halfSize * 1.0005, c.z);
      quadPosition = p;
      gl_Position = projection * vec4(p, 1.0);
    }
  } else {
    // If so, invalidate the clip coordinate to ensure that it will be clipped.
    gl_Position.w = 0.0;
  }
}
