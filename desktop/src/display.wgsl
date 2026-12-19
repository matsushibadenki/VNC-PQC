struct VertexOut {
    @builtin(position) position: vec4f,
    @location(0) uv: vec2f,
}

@group(0) @binding(0) var screen: texture_2d<f32>;
@group(0) @binding(1) var screenSampler: sampler;

@vertex fn vertex(@builtin(vertex_index) index: u32) -> VertexOut {
    let corners = array<vec2f, 3>(vec2f(0.0, 0.0), vec2f(2.0, 0.0), vec2f(0.0, 2.0));
    let uv = corners[index];
    return VertexOut(vec4f(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0), uv);
}

@fragment fn fragment(in: VertexOut) -> @location(0) vec4f {
    return textureSample(screen, screenSampler, in.uv);
}
