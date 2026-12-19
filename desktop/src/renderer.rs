use anyhow::{Context, Result};
use vnc_core::frame::Pixels;
use wgpu::*;

pub struct Renderer {
    surface: Surface<'static>,
    device: Device,
    queue: Queue,
    config: SurfaceConfiguration,
    pipeline: RenderPipeline,
    texture: Option<DisplayTexture>,
    sampler: Sampler,
}

struct DisplayTexture {
    size: (u32, u32),
    texture: Texture,
    bind_group: BindGroup,
}

impl Renderer {
    pub fn new(window: &tauri::Window) -> Result<Self> {
        let instance = Instance::new(&InstanceDescriptor {
            backends: Backends::PRIMARY,
            ..Default::default()
        });
        let surface = instance.create_surface(window.clone())?;
        let adapter = pollster::block_on(instance.request_adapter(&RequestAdapterOptions {
            compatible_surface: Some(&surface),
            ..Default::default()
        }))?;
        let (device, queue) =
            pollster::block_on(adapter.request_device(&DeviceDescriptor::default()))?;
        let size = window.inner_size()?;
        let mut config = surface
            .get_default_config(&adapter, size.width.max(1), size.height.max(1))
            .context("native window does not support rendering")?;
        if let Some(format) = surface
            .get_capabilities(&adapter)
            .formats
            .into_iter()
            .find(TextureFormat::is_srgb)
        {
            config.format = format;
        }
        surface.configure(&device, &config);
        let shader = device.create_shader_module(ShaderModuleDescriptor {
            label: Some("Remote display"),
            source: ShaderSource::Wgsl(include_str!("display.wgsl").into()),
        });
        let pipeline = device.create_render_pipeline(&RenderPipelineDescriptor {
            label: Some("Remote display"),
            layout: None,
            vertex: VertexState {
                module: &shader,
                entry_point: Some("vertex"),
                compilation_options: Default::default(),
                buffers: &[],
            },
            fragment: Some(FragmentState {
                module: &shader,
                entry_point: Some("fragment"),
                compilation_options: Default::default(),
                targets: &[Some(config.format.into())],
            }),
            primitive: PrimitiveState::default(),
            depth_stencil: None,
            multisample: MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        let sampler = device.create_sampler(&SamplerDescriptor {
            mag_filter: FilterMode::Linear,
            min_filter: FilterMode::Linear,
            ..Default::default()
        });
        Ok(Self {
            surface,
            device,
            queue,
            config,
            pipeline,
            texture: None,
            sampler,
        })
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        if width != 0 && height != 0 && (self.config.width, self.config.height) != (width, height) {
            self.config.width = width;
            self.config.height = height;
            self.surface.configure(&self.device, &self.config);
        }
    }

    pub fn update(&mut self, pixels: &Pixels) {
        let size = (pixels.width as u32, pixels.height as u32);
        let extent = Extent3d {
            width: size.0,
            height: size.1,
            depth_or_array_layers: 1,
        };
        if self
            .texture
            .as_ref()
            .is_none_or(|texture| texture.size != size)
        {
            let texture = self.device.create_texture(&TextureDescriptor {
                label: Some("Remote framebuffer"),
                size: extent,
                mip_level_count: 1,
                sample_count: 1,
                dimension: TextureDimension::D2,
                format: if self.config.format.is_srgb() {
                    TextureFormat::Rgba8UnormSrgb
                } else {
                    TextureFormat::Rgba8Unorm
                },
                usage: TextureUsages::TEXTURE_BINDING | TextureUsages::COPY_DST,
                view_formats: &[],
            });
            let view = texture.create_view(&TextureViewDescriptor::default());
            let bind_group = self.device.create_bind_group(&BindGroupDescriptor {
                label: Some("Remote framebuffer"),
                layout: &self.pipeline.get_bind_group_layout(0),
                entries: &[
                    BindGroupEntry {
                        binding: 0,
                        resource: BindingResource::TextureView(&view),
                    },
                    BindGroupEntry {
                        binding: 1,
                        resource: BindingResource::Sampler(&self.sampler),
                    },
                ],
            });
            self.texture = Some(DisplayTexture {
                texture,
                bind_group,
                size,
            });
        }
        let texture = self.texture.as_ref().expect("display texture");
        self.queue.write_texture(
            texture.texture.as_image_copy(),
            &pixels.rgba,
            TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(size.0 * 4),
                rows_per_image: Some(size.1),
            },
            extent,
        );
    }

    pub fn clear(&mut self) {
        self.texture = None;
    }

    pub fn draw(&mut self) -> Result<()> {
        let output = match self.surface.get_current_texture() {
            Ok(output) => output,
            Err(SurfaceError::Timeout) => return Ok(()),
            Err(SurfaceError::Lost | SurfaceError::Outdated) => {
                self.surface.configure(&self.device, &self.config);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let view = output
            .texture
            .create_view(&TextureViewDescriptor::default());
        let mut commands = self
            .device
            .create_command_encoder(&CommandEncoderDescriptor::default());
        {
            let mut pass = commands.begin_render_pass(&RenderPassDescriptor {
                label: Some("Display"),
                color_attachments: &[Some(RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    depth_slice: None,
                    ops: Operations {
                        load: LoadOp::Clear(Color::BLACK),
                        store: StoreOp::Store,
                    },
                })],
                ..Default::default()
            });
            if let Some(texture) = &self.texture {
                let (width, height) = (self.config.width as f32, self.config.height as f32);
                let (remote_width, remote_height) = (texture.size.0 as f32, texture.size.1 as f32);
                let scale = (width / remote_width).min(height / remote_height);
                let (w, h) = (remote_width * scale, remote_height * scale);
                pass.set_viewport((width - w) / 2.0, (height - h) / 2.0, w, h, 0.0, 1.0);
                pass.set_pipeline(&self.pipeline);
                pass.set_bind_group(0, &texture.bind_group, &[]);
                pass.draw(0..3, 0..1);
            }
        }
        self.queue.submit([commands.finish()]);
        output.present();
        Ok(())
    }
}
