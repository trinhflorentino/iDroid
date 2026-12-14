// SPDX-License-Identifier: GPL-3.0-or-later

// A Metal texture over an IOSurface, both ways: what the GPU draws into the surface a CPU
// reads from the surface's own memory under its lock, and what a CPU writes there under a
// lock the GPU reads. This is how the render server's pictures reach the display, and how
// an app's reach the render server.
//   metalsurf       prints what each step gave; "done" where every value read back is right
// Its shaders are metaltri's (metaltri.metal), carried in the binary's __DATA,__metallib.
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <stdio.h>
#include <string.h>

// The physical plane is portrait. A landscape render target is wider than a row of it.
enum { kWidth = 64, kHeight = 96 };

static int fail(const char* what, NSError* error) {
  printf("metalsurf: %s%s%s\n", what, error ? ": " : "", error ? error.localizedDescription.UTF8String : "");
  return 1;
}

static uint32_t pattern(int x, int y, uint32_t salt) {
  return 0xff000000u | ((uint32_t)(x * 2 + salt) & 0xff) << 16 | ((uint32_t)(y * 3 + salt) & 0xff) << 8 |
         ((uint32_t)(x ^ y) & 0xff);
}

static void writePattern(IOSurfaceRef surface, uint32_t salt) {
  const size_t row = IOSurfaceGetBytesPerRow(surface);
  IOSurfaceLock(surface, 0, NULL);
  uint8_t* base = IOSurfaceGetBaseAddress(surface);
  for (int y = 0; y < kHeight; ++y) {
    uint32_t* dst = (uint32_t*)(base + y * row);
    for (int x = 0; x < kWidth; ++x) dst[x] = pattern(x, y, salt);
  }
  IOSurfaceUnlock(surface, 0, NULL);
}

static bool run(id<MTLCommandBuffer> cb, const char* what) {
  [cb commit];
  [cb waitUntilCompleted];
  if (cb.status == MTLCommandBufferStatusCompleted) return true;
  printf("metalsurf: %s: the command buffer ended with status %lu: %s\n", what, (unsigned long)cb.status,
         cb.error.localizedDescription.UTF8String);
  return false;
}

// Metal SPI used by the window server for its landscape framebuffer. On an M4, a shader
// sees the plane as it lies, even through the same texture the previous pass drew into.
@protocol SurfaceRotation <NSObject>
- (void)setRotation:(NSUInteger)rotation;
- (NSUInteger)rotation;
- (void)setFramebufferOnly:(BOOL)only;
@end

static void copyPixels(id<MTLBlitCommandEncoder> be, id<MTLTexture> texture, id<MTLBuffer> pixels) {
  [be copyFromTexture:texture
              sourceSlice:0
              sourceLevel:0
             sourceOrigin:MTLOriginMake(0, 0, 0)
               sourceSize:MTLSizeMake(kWidth, kHeight, 1)
                 toBuffer:pixels
        destinationOffset:0
   destinationBytesPerRow:kWidth * 4
 destinationBytesPerImage:kWidth * kHeight * 4];
}

static int turnedFrames(id<MTLCommandQueue> queue, id<MTLLibrary> library, id<MTLTexture> alias,
                        id<MTLBuffer> pixels) {
  id<MTLDevice> device = queue.device;
  IOSurfaceRef surface = alias.iosurface;
  MTLRenderPipelineDescriptor* pd = [MTLRenderPipelineDescriptor new];
  pd.vertexFunction = [library newFunctionWithName:@"whole_vertex"];
  pd.colorAttachments[0].pixelFormat = alias.pixelFormat;
  NSError* error = nil;
  pd.fragmentFunction = [library newFunctionWithName:@"surface_coords"];
  id<MTLRenderPipelineState> draw = [device newRenderPipelineStateWithDescriptor:pd error:&error];
  if (!draw) return fail("no coordinate pipeline", error);
  pd.fragmentFunction = [library newFunctionWithName:@"surface_capture"];
  id<MTLRenderPipelineState> capture = [device newRenderPipelineStateWithDescriptor:pd error:&error];
  if (!capture) return fail("no capture pipeline", error);
  MTLTextureDescriptor* td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:alias.pixelFormat
                                                                                width:kWidth
                                                                               height:kHeight
                                                                            mipmapped:NO];
  td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
  td.storageMode = MTLStorageModePrivate;
  id<MTLTexture> copy = [device newTextureWithDescriptor:td];
  id<MTLBuffer> sampled = [device newBufferWithLength:pixels.length options:MTLResourceStorageModeShared];
  if (!copy || !sampled) return fail("no capture target", nil);
  td.storageMode = MTLStorageModeShared;
  if (![td respondsToSelector:@selector(setRotation:)] || ![td respondsToSelector:@selector(setFramebufferOnly:)])
    return fail("missing framebuffer descriptor SPI", nil);
  [(id<SurfaceRotation>)td setFramebufferOnly:YES];
  const size_t row = IOSurfaceGetBytesPerRow(surface);
  int bad = 0;
  for (int r = 0; r < 4; ++r) {
    td.width = (r & 1) ? kHeight : kWidth;
    td.height = (r & 1) ? kWidth : kHeight;
    [(id<SurfaceRotation>)td setRotation:r];
    id<MTLTexture> frame = [device newTextureWithDescriptor:td iosurface:surface plane:0];
    if (!frame) return fail("no framebuffer texture", nil);
    if (r == 2) {
      frame = [frame newTextureViewWithPixelFormat:frame.pixelFormat];
      if (!frame) return fail("no framebuffer view", nil);
    }
    bool metadata = frame.width == td.width && frame.height == td.height && frame.framebufferOnly &&
                    frame.iosurface == surface && [frame respondsToSelector:@selector(rotation)] &&
                    [(id<SurfaceRotation>)frame rotation] == (NSUInteger)r;

    // Leave two edges of the old pattern on Load. Capture the backdrop in the next pass and
    // blit through another texture over the same surface, all in one command buffer.
    writePattern(surface, 100 + r);
    id<MTLCommandBuffer> cb = [queue commandBuffer];
    MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
    rp.colorAttachments[0].texture = frame;
    rp.colorAttachments[0].loadAction = MTLLoadActionLoad;
    rp.colorAttachments[0].storeAction = r == 3 ? MTLStoreActionUnknown : MTLStoreActionStore;
    id<MTLParallelRenderCommandEncoder> parallel = nil;
    id<MTLRenderCommandEncoder> re;
    if (r == 1) {
      parallel = [cb parallelRenderCommandEncoderWithDescriptor:rp];
      re = [parallel renderCommandEncoder];
    } else {
      re = [cb renderCommandEncoderWithDescriptor:rp];
    }
    if (!re) return fail("no framebuffer encoder", nil);
    if (rp.colorAttachments[0].texture != frame) return fail("encoder changed the pass descriptor", nil);
    // Reuse the descriptor while the first encoder is still open.
    rp.colorAttachments[0].texture = copy;
    rp.colorAttachments[0].loadAction = MTLLoadActionDontCare;
    rp.colorAttachments[0].storeAction = MTLStoreActionStore;
    if (r == 3) [re setColorStoreAction:MTLStoreActionStore atIndex:0];
    [re setRenderPipelineState:draw];
    [re setScissorRect:(MTLScissorRect){0, 0, td.width - 5, td.height - 3}];
    [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [re endEncoding];
    [parallel endEncoding];
    re = [cb renderCommandEncoderWithDescriptor:rp];
    [re setRenderPipelineState:capture];
    [re setFragmentTexture:frame atIndex:0];
    [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [re endEncoding];
    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
    copyPixels(be, copy, sampled);
    copyPixels(be, alias, pixels);
    [be endEncoding];
    if (!run(cb, "the turned frame")) return 1;

    const uint32_t *read = sampled.contents, *blit = pixels.contents;
    int shader = 0, other = 0, final = 0;
    IOSurfaceLock(surface, kIOSurfaceLockReadOnly, NULL);
    const uint8_t* base = IOSurfaceGetBaseAddress(surface);
    for (int y = 0; y < kHeight; ++y) {
      const uint32_t* stored = (const uint32_t*)(base + y * row);
      for (int x = 0; x < kWidth; ++x) {
        int u = r == 1 ? y : r == 2 ? kWidth - 1 - x : r == 3 ? kHeight - 1 - y : x;
        int v = r == 1 ? kWidth - 1 - x : r == 2 ? kHeight - 1 - y : r == 3 ? x : y;
        uint32_t want = u < (int)td.width - 5 && v < (int)td.height - 3
                            ? 0xff000000u | (u << 16) | (v << 8)
                            : pattern(x, y, 100 + r);
        shader += read[y * kWidth + x] != ((want & 0x00ffff00u) | kWidth | (kHeight << 24));
        other += blit[y * kWidth + x] != want;
        final += stored[x] != want;
      }
    }
    IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL);
    printf("metalsurf: rotation %d: metadata %s, wrong pixels: shader %d, alias %d, surface %d\n", r,
           metadata ? "ok" : "wrong", shader, other, final);
    bad += !metadata + shader + other + final;
  }
  return bad;
}

int main(void) {
  @autoreleasepool {
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) return fail("no Metal device", nil);
    unsigned long size = 0;
    const uint8_t* lib = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &size);
    if (!lib || !size) return fail("no metallib in the binary", nil);
    NSError* error = nil;
    id<MTLLibrary> library =
        [device newLibraryWithData:dispatch_data_create(lib, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT)
                             error:&error];
    if (!library) return fail("no library", error);
    MTLRenderPipelineDescriptor* pd = [MTLRenderPipelineDescriptor new];
    pd.vertexFunction = [library newFunctionWithName:@"tri_vertex_own"];
    pd.fragmentFunction = [library newFunctionWithName:@"tri_fragment_own"];
    pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    id<MTLRenderPipelineState> pipeline = [device newRenderPipelineStateWithDescriptor:pd error:&error];
    if (!pipeline) return fail("no render pipeline", error);
    id<MTLCommandQueue> queue = [device newCommandQueue];

    NSDictionary* props = @{
      (id)kIOSurfaceWidth : @(kWidth),
      (id)kIOSurfaceHeight : @(kHeight),
      (id)kIOSurfaceBytesPerElement : @4,
      (id)kIOSurfacePixelFormat : @((uint32_t)'BGRA'),
    };
    IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surface) return fail("no IOSurface", nil);
    const size_t row = IOSurfaceGetBytesPerRow(surface);
    printf("metalsurf: surface %u, %zu x %zu, %zu bytes a row, seed %u\n", IOSurfaceGetID(surface),
           IOSurfaceGetWidth(surface), IOSurfaceGetHeight(surface), row, IOSurfaceGetSeed(surface));
    // Something else there first, so pixels the GPU never wrote back show.
    IOSurfaceLock(surface, 0, NULL);
    memset(IOSurfaceGetBaseAddress(surface), 0x33, row * kHeight);
    IOSurfaceUnlock(surface, 0, NULL);

    MTLTextureDescriptor* td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                  width:kWidth
                                                                                 height:kHeight
                                                                              mipmapped:NO];
    td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    id<MTLTexture> texture = [device newTextureWithDescriptor:td iosurface:surface plane:0];
    if (!texture) return fail("no texture over the surface", nil);
    printf("metalsurf: texture over the surface made\n");

    // 1. The GPU draws; the CPU reads the surface.
    id<MTLCommandBuffer> cb = [queue commandBuffer];
    MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
    rp.colorAttachments[0].texture = texture;
    rp.colorAttachments[0].loadAction = MTLLoadActionClear;
    rp.colorAttachments[0].storeAction = MTLStoreActionStore;
    rp.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 1, 1);
    id<MTLRenderCommandEncoder> re = [cb renderCommandEncoderWithDescriptor:rp];
    [re setRenderPipelineState:pipeline];
    [re drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [re endEncoding];
    if (!run(cb, "the draw")) return 1;
    int bad = 0, checked = 0;
    IOSurfaceLock(surface, kIOSurfaceLockReadOnly, NULL);
    const uint8_t* p = IOSurfaceGetBaseAddress(surface);
    const uint8_t inside[4] = {64, 128, 255, 255}, outside[4] = {255, 0, 0, 255};
    for (int y = 0; y < kHeight; ++y) {
      for (int x = 0; x < kWidth; ++x) {
        // The triangle is the half below the diagonal from the top left to the bottom right:
        // a pixel's centre against x / width = y / height; those near it are the rasteriser's.
        const int side = (2 * x + 1) * kHeight - (2 * y + 1) * kWidth;
        if (side > -2 * kWidth && side < 2 * kWidth) continue;
        const uint8_t* want = side < 0 ? inside : outside;
        const uint8_t* px = p + y * row + x * 4;
        checked++;
        if (memcmp(px, want, 4) != 0 && bad++ < 3)
          printf("metalsurf: drawn: pixel (%d, %d) is %u %u %u %u, expected %u %u %u %u\n", x, y, px[0], px[1],
                 px[2], px[3], want[0], want[1], want[2], want[3]);
      }
    }
    IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL);
    printf("metalsurf: the GPU's draw read from the surface: %d of %d pixels wrong, seed %u\n", bad, checked,
           IOSurfaceGetSeed(surface));

    // 2. The CPU writes the surface; the GPU reads it. Twice, so a second write is seen too.
    id<MTLBuffer> pixels = [device newBufferWithLength:kWidth * kHeight * 4 options:MTLResourceStorageModeShared];
    int bad_reads = 0;
    for (uint32_t salt = 1; salt <= 2; ++salt) {
      writePattern(surface, salt * 40);
      memset(pixels.contents, 0x5a, pixels.length);
      cb = [queue commandBuffer];
      id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
      copyPixels(be, texture, pixels);
      [be endEncoding];
      if (!run(cb, "the read")) return 1;
      const uint32_t* got = pixels.contents;
      int wrong = 0;
      for (int y = 0; y < kHeight; ++y)
        for (int x = 0; x < kWidth; ++x)
          if (got[y * kWidth + x] != pattern(x, y, salt * 40) && wrong++ < 2)
            printf("metalsurf: write %u: pixel (%d, %d) is %#x, expected %#x\n", salt, x, y, got[y * kWidth + x],
                   pattern(x, y, salt * 40));
      printf("metalsurf: the CPU's write %u read by the GPU: %d of %d pixels wrong, seed %u\n", salt, wrong,
             kWidth * kHeight, IOSurfaceGetSeed(surface));
      bad_reads += wrong;
    }
    // 3. A landscape draw and the reads of its portrait surface in the same command buffer.
    int bad_turns = turnedFrames(queue, library, texture, pixels);
    CFRelease(surface);
    if (bad || bad_reads || bad_turns) return 1;
  }
  printf("done\n");
  return 0;
}
