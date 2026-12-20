// SPDX-License-Identifier: GPL-3.0-or-later
// With Vulkan headers installed, run without a driver:
// cc -std=gnu11 -pthread tests/host/vulkanadapttest.c -o build/host/vulkanadapttest
#include <assert.h>

#include "../../gpu/host/vulkan_adapt.c"

static unsigned calls, seen;

static void VKAPI_CALL barriers(VkCommandBuffer cb, VkPipelineStageFlags src, VkPipelineStageFlags dst,
                                VkDependencyFlags flags, uint32_t nm, const VkMemoryBarrier* m,
                                uint32_t nb, const VkBufferMemoryBarrier* b, uint32_t n,
                                const VkImageMemoryBarrier* images) {
    const unsigned sizes[] = {16, 1, 2, 1};
    assert(calls < 4 && n == sizes[calls]);
    assert(flags == VK_DEPENDENCY_BY_REGION_BIT && !nm && !nb);
    assert(src == (calls == 2 ? VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT : VK_PIPELINE_STAGE_TRANSFER_BIT));
    assert(dst == VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);
    for (unsigned i = 0; i < n; i++) {
        assert(H(images[i].image) == ++seen);
        assert(images[i].newLayout == VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
        assert(images[i].dstAccessMask == VK_ACCESS_SHADER_READ_BIT);
    }
    calls++;
}

static const VkWriteDescriptorSet* original;
static void VKAPI_CALL writes(VkDevice dev, uint32_t nw, const VkWriteDescriptorSet* w,
                              uint32_t nc, const VkCopyDescriptorSet* copies) {
    assert(!nc && !copies);
    assert((nw == 1) == (w == original));
    assert(w[0].pImageInfo == original[0].pImageInfo);
    for (unsigned i = 1; i < nw; i++) {
        assert(w[i].pImageInfo != original[i].pImageInfo);
        assert(w[i].pImageInfo[0].imageLayout == VK_IMAGE_LAYOUT_GENERAL);
        assert(w[i].pImageInfo[1].imageLayout == VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL);
    }
    calls++;
}

// Check the last representable bit, and the next write in the large-batch path.
static void VKAPI_CALL sparse_writes(VkDevice dev, uint32_t nw, const VkWriteDescriptorSet* w,
                                     uint32_t nc, const VkCopyDescriptorSet* copies) {
    assert((nw == 64 || nw == 65) && !nc && !copies && w != original);
    for (unsigned i = 0; i < nw; i++) {
        assert(w[i].dstBinding == i);
        if (i == 31 || i >= 63) {
            assert(w[i].pImageInfo != original[i].pImageInfo);
            assert(w[i].pImageInfo[0].imageLayout == VK_IMAGE_LAYOUT_GENERAL);
            assert(w[i].pImageInfo[1].imageLayout == VK_IMAGE_LAYOUT_DEPTH_STENCIL_READ_ONLY_OPTIMAL);
        } else {
            assert(w[i].pImageInfo == original[i].pImageInfo);
        }
    }
    calls++;
}

// A worker can retire a buffer that another recorder last used, and the driver
// can return the very same handle on the next allocation.
static void* retire(void* handle) {
    forget_command((VkCommandBuffer)handle);
    return NULL;
}

static void handle_reuse(void) {
    Command* old = calloc(1, sizeof *old);
    Command* replacement = calloc(1, sizeof *replacement);
    VkCommandBuffer cb = (VkCommandBuffer)replacement;
    map_put(&commands, H(cb), old);
    assert(command_of(cb) == old);
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, retire, cb));
    assert(!pthread_join(thread, NULL));
    map_put(&commands, H(cb), replacement);
    CmdSetCullMode(cb, VK_CULL_MODE_BACK_BIT);
    assert(replacement->state.cull == VK_CULL_MODE_BACK_BIT);
    forget_command(cb);
}

static VkResult VKAPI_CALL compile_variant(VkDevice device, VkPipelineCache cache, uint32_t count,
                                            const VkGraphicsPipelineCreateInfo* info,
                                            const VkAllocationCallbacks* alloc, VkPipeline* out) {
    assert(count == 1 && cache == VK_NULL_HANDLE);
    calls++;
    *out = (VkPipeline)(uintptr_t)(1 + info->pRasterizationState->cullMode);
    return VK_SUCCESS;
}

static void* record(void* arg) {
    Pipe* pipe = arg;
    for (unsigned i = 0; i < 10000; i++) {
        State state = {.cull = i % 3, .depth_test = i % 2};
        assert(H(variant(pipe, &state)) == 1 + state.cull);
    }
    return NULL;
}

static void concurrent_variants(void) {
    Device device = {.CreateGraphicsPipelines = compile_variant};
    VkPipelineRasterizationStateCreateInfo raster = {0};
    Pipe pipe = {.device = &device, .dynamic = D_CULL, .lock = PTHREAD_MUTEX_INITIALIZER};
    pipe.info.pRasterizationState = &raster;
    pthread_t threads[4];
    calls = 0;
    for (unsigned i = 0; i < 4; i++) assert(!pthread_create(&threads[i], NULL, record, &pipe));
    for (unsigned i = 0; i < 4; i++) assert(!pthread_join(threads[i], NULL));
    assert(calls == 3);
    for (Variant* v = pipe.variants; v;) {
        Variant* next = v->next;
        free(v);
        v = next;
    }
    pthread_mutex_destroy(&pipe.lock);
}

static unsigned binds;
static void VKAPI_CALL bind_variant(VkCommandBuffer cb, VkPipelineBindPoint point, VkPipeline p) {
    assert(point == VK_PIPELINE_BIND_POINT_GRAPHICS);
    assert(H(p) == (binds == 1 ? 3 : 1));
    binds++;
}

static void repeated_draws(void) {
    Device device = {.CreateGraphicsPipelines = compile_variant, .CmdBindPipeline = bind_variant};
    VkPipelineRasterizationStateCreateInfo raster = {0};
    Pipe pipe = {.device = &device, .dynamic = D_CULL, .lock = PTHREAD_MUTEX_INITIALIZER};
    pipe.info.pRasterizationState = &raster;
    Command* c = calloc(1, sizeof *c);
    c->device = &device;
    VkCommandBuffer cb = (VkCommandBuffer)c;
    map_put(&commands, H(cb), c);
    map_put(&pipes, H(&pipe), &pipe);
    calls = 0;
    for (unsigned i = 0; i < 100; i++) {
        CmdBindPipeline(cb, VK_PIPELINE_BIND_POINT_GRAPHICS, (VkPipeline)&pipe);
        CmdSetCullMode(cb, VK_CULL_MODE_NONE);
        CmdSetDepthTestEnable(cb, i % 2);
        before_draw(cb, c);
    }
    assert(binds == 1 && calls == 1);
    CmdSetCullMode(cb, VK_CULL_MODE_BACK_BIT);
    before_draw(cb, c);
    assert(binds == 2 && calls == 2);
    reset_state(c);
    CmdBindPipeline(cb, VK_PIPELINE_BIND_POINT_GRAPHICS, (VkPipeline)&pipe);
    before_draw(cb, c);
    assert(binds == 3 && calls == 2);
    forget_command(cb);
    map_take(&pipes, H(&pipe));
    for (Variant* v = pipe.variants; v;) {
        Variant* next = v->next;
        free(v);
        v = next;
    }
    pthread_mutex_destroy(&pipe.lock);
}

static VkResult VKAPI_CALL submit(VkQueue q, uint32_t n, const VkSubmitInfo* s, VkFence fence) {
    assert(H(fence) == 42);
    for (unsigned i = 0; i < n; i++) {
        const VkTimelineSemaphoreSubmitInfo* t = s[i].pNext;
        assert(t->waitSemaphoreValueCount == i && s[i].waitSemaphoreCount == i);
        assert(t->signalSemaphoreValueCount == 1 && s[i].signalSemaphoreCount == 1);
        assert(s[i].commandBufferCount == 2);
        for (unsigned j = 0; j < i; j++) {
            assert(H(s[i].pWaitSemaphores[j]) == 10 + j);
            assert(s[i].pWaitDstStageMask[j] == VK_PIPELINE_STAGE_TRANSFER_BIT);
            assert(t->pWaitSemaphoreValues[j] == 100 + j);
        }
        assert(H(s[i].pSignalSemaphores[0]) == 10 + i);
        assert(t->pSignalSemaphoreValues[0] == 100 + i);
        for (unsigned j = 0; j < 2; j++)
            assert(H(s[i].pCommandBuffers[j]) == 20 + i + j);
    }
    return VK_SUCCESS;
}

static void submissions(void) {
    Device device = {.QueueSubmit = submit};
    VkQueue q = (VkQueue)&device;
    map_put(&queues, H(q), &device);
    VkSubmitInfo2 s[7] = {0};
    VkSemaphoreSubmitInfo sem[7] = {0};
    VkCommandBufferSubmitInfo cmd[8] = {0};
    for (unsigned i = 0; i < 8; i++) cmd[i].commandBuffer = (VkCommandBuffer)(uintptr_t)(20 + i);
    for (unsigned i = 0; i < 7; i++) {
        sem[i].semaphore = (VkSemaphore)(uintptr_t)(10 + i);
        sem[i].value = 100 + i;
        sem[i].stageMask = VK_PIPELINE_STAGE_2_COPY_BIT;
        s[i].waitSemaphoreInfoCount = i;
        s[i].pWaitSemaphoreInfos = sem;
        s[i].signalSemaphoreInfoCount = 1;
        s[i].pSignalSemaphoreInfos = sem + i;
        s[i].commandBufferInfoCount = 2;
        s[i].pCommandBufferInfos = cmd + i;
    }
    for (unsigned n = 0; n <= 7; n++)
        assert(QueueSubmit2(q, n, s, (VkFence)(uintptr_t)42) == VK_SUCCESS);
    map_take(&queues, H(q));
}

static unsigned fail_mode = 0, draws_seen = 0, binds_seen = 0;

static VkResult VKAPI_CALL fail_compile(VkDevice dev_, VkPipelineCache cache_, uint32_t cnt_,
                                        const VkGraphicsPipelineCreateInfo* inf_,
                                        const VkAllocationCallbacks* alloc_, VkPipeline* out_) {
    (void)dev_; (void)alloc_;
    assert(cnt_ == 1 && cache_ == VK_NULL_HANDLE);
    if (fail_mode == 1 || (fail_mode == 2 && inf_->pRasterizationState->cullMode != 0))
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    *out_ = (VkPipeline)(uintptr_t)(10 + inf_->pRasterizationState->cullMode);
    return VK_SUCCESS;
}

static void VKAPI_CALL rec_bind(VkCommandBuffer cb_, VkPipelineBindPoint pt_, VkPipeline p_) {
    (void)cb_; (void)pt_; (void)p_;
    binds_seen++;
}

static void VKAPI_CALL rec_draw(VkCommandBuffer cb_, uint32_t a_, uint32_t b_, uint32_t c_, uint32_t d_) {
    (void)cb_; (void)a_; (void)b_; (void)c_; (void)d_;
    draws_seen++;
}

static VkResult VKAPI_CALL ok_end(VkCommandBuffer cb_) {
    (void)cb_;
    return VK_SUCCESS;
}

static void VKAPI_CALL dummy_next_fn(void) {}
static void VKAPI_CALL stub_pd_features(VkPhysicalDevice pd, VkPhysicalDeviceFeatures* f) {
    (void)pd;
    memset(f, 0, sizeof *f);
}
static PFN_vkVoidFunction VKAPI_CALL stub_gipa(VkInstance inst, const char* name) {
    (void)inst;
    if (!strcmp(name, "vkGetPhysicalDeviceFeatures")) return (PFN_vkVoidFunction)stub_pd_features;
    return dummy_next_fn;
}

static uint32_t stub_pd_api;
static uint32_t stub_pd_vendor, stub_pd_driver;
static const char* stub_pd_name;
static VkResult stub_enum_result = VK_SUCCESS;
static int stub_incomplete_list_once = 0;
static PFN_vkVoidFunction VKAPI_CALL stub_gdpa(VkDevice dev, const char* name) {
    (void)dev;
    (void)name;
    return dummy_next_fn;
}
static VkResult VKAPI_CALL stub_enum_pd(VkInstance inst, uint32_t* count, VkPhysicalDevice* out) {
    if (stub_enum_result != VK_SUCCESS) return stub_enum_result;
    if (!out) {
        *count = 1;
        return VK_SUCCESS;
    }
    if (stub_incomplete_list_once) {
        stub_incomplete_list_once = 0;
        *count = 0;
        return VK_INCOMPLETE;
    }
    if (*count >= 1) out[0] = (VkPhysicalDevice)((uintptr_t)inst + 0x1000);
    *count = 1;
    return VK_SUCCESS;
}
static void VKAPI_CALL stub_pd_props(VkPhysicalDevice pd, VkPhysicalDeviceProperties* props) {
    (void)pd;
    memset(props, 0, sizeof *props);
    props->apiVersion = stub_pd_api;
    props->vendorID = stub_pd_vendor;
    props->driverVersion = stub_pd_driver;
    if (stub_pd_name) strcpy(props->deviceName, stub_pd_name);
}
static VkResult VKAPI_CALL stub_enum_dev_exts(VkPhysicalDevice pd, const char* layer, uint32_t* n,
                                              VkExtensionProperties* exts) {
    (void)pd;
    (void)layer;
    (void)exts;
    *n = 0;
    return VK_SUCCESS;
}

// Mali-G68 r38p1's driver: ARM's name of the raster order extension, no shaderInt64.
static VkResult VKAPI_CALL g68_enum_dev_exts(VkPhysicalDevice pd, const char* layer, uint32_t* n,
                                             VkExtensionProperties* exts) {
    (void)pd;
    (void)layer;
    if (exts) strcpy(exts[0].extensionName, RASTER_ORDER_ARM);
    *n = 1;
    return VK_SUCCESS;
}
static VkResult VKAPI_CALL g68_create_device(VkPhysicalDevice pd, const VkDeviceCreateInfo* info,
                                             const VkAllocationCallbacks* alloc, VkDevice* out) {
    (void)pd;
    (void)alloc;
    const VkPhysicalDeviceFeatures2* f = info->pNext;
    assert(!f->features.shaderInt64 && f->features.shaderInt16);
    assert(info->enabledExtensionCount == 2);
    assert(!strcmp(info->ppEnabledExtensionNames[0], "VK_KHR_swapchain"));
    assert(!strcmp(info->ppEnabledExtensionNames[1], RASTER_ORDER_ARM));
    *out = (VkDevice)(uintptr_t)0x4003;
    return VK_SUCCESS;
}

int main(void) {
    repeated_draws();
    submissions();
    puts("Vulkan adapter: repeated draws, state reset and submission batches passed");
    handle_reuse();
    concurrent_variants();
    calls = 0;
    puts("Vulkan adapter: reused handle and concurrent pipeline variants passed");
    Device device = {.CmdPipelineBarrier = barriers, .UpdateDescriptorSets = writes};
    Command command = {.device = &device};
    VkCommandBuffer cb = (VkCommandBuffer)&command;
    map_put(&commands, H(cb), &command);
    VkImageMemoryBarrier2 images[20] = {0};
    for (unsigned i = 0; i < 20; i++) {
        images[i].image = (VkImage)(uintptr_t)(i + 1);
        images[i].srcStageMask = i == 17 || i == 18 ? VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT
                                  : i % 2 ? VK_PIPELINE_STAGE_2_BLIT_BIT : VK_PIPELINE_STAGE_2_COPY_BIT;
        images[i].dstStageMask = VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT;
        images[i].dstAccessMask = VK_ACCESS_2_SHADER_SAMPLED_READ_BIT;
        images[i].newLayout = VK_IMAGE_LAYOUT_READ_ONLY_OPTIMAL;
        images[i].subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    }
    VkDependencyInfo dep = {.dependencyFlags = VK_DEPENDENCY_BY_REGION_BIT,
                            .imageMemoryBarrierCount = 20, .pImageMemoryBarriers = images};
    CmdPipelineBarrier2(cb, &dep);
    assert(calls == 4 && seen == 20);

    VkDevice dev = (VkDevice)&device;
    map_put(&devices, H(dev), &device);
    ImageFacts depth = {.format = VK_FORMAT_D24_UNORM_S8_UINT};
    VkImageView view = (VkImageView)&depth;
    map_put(&views, H(view), &depth);
    VkDescriptorImageInfo infos[] = {{.imageLayout = VK_IMAGE_LAYOUT_GENERAL},
                                     {.imageView = view, .imageLayout = VK_IMAGE_LAYOUT_READ_ONLY_OPTIMAL}};
    VkWriteDescriptorSet w[18] = {0};
    original = w;
    w[0].descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    w[0].descriptorCount = 1;
    w[0].pImageInfo = (const VkDescriptorImageInfo*)(uintptr_t)1; // ignored for buffers
    for (unsigned i = 1; i < 18; i++) {
        w[i].descriptorType = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
        w[i].descriptorCount = 2;
        w[i].pImageInfo = infos;
    }
    calls = 0;
    UpdateDescriptorSets(dev, 1, w, 0, NULL);
    UpdateDescriptorSets(dev, 2, w, 0, NULL);
    UpdateDescriptorSets(dev, 18, w, 0, NULL);
    assert(calls == 3 && infos[1].imageLayout == VK_IMAGE_LAYOUT_READ_ONLY_OPTIMAL);
    VkWriteDescriptorSet mixed[65];
    for (unsigned i = 0; i < 65; i++) {
        mixed[i] = w[i == 31 || i >= 63 ? 1 : 0];
        mixed[i].dstBinding = i;
    }
    original = mixed;
    device.UpdateDescriptorSets = sparse_writes;
    UpdateDescriptorSets(dev, 64, mixed, 0, NULL);
    UpdateDescriptorSets(dev, 65, mixed, 0, NULL);
    assert(calls == 5 && infos[1].imageLayout == VK_IMAGE_LAYOUT_READ_ONLY_OPTIMAL);
    puts("Vulkan adapter: 20 image barriers in 4 calls, descriptor updates passed");

    assert(!adaptable_api(VK_MAKE_API_VERSION(0, 1, 0, 68)));
    assert(adaptable_api(VK_API_VERSION_1_1));
    assert(adaptable_api(VK_MAKE_API_VERSION(0, 1, 1, 213)));
    assert(adaptable_api(VK_MAKE_API_VERSION(0, 1, 2, 198)));
    assert(!adaptable_api(VK_API_VERSION_1_3));
    assert(!adaptable_api(VK_MAKE_API_VERSION(0, 1, 4, 305)));
    assert(!adaptable_api(VK_MAKE_API_VERSION(1, 1, 1, 0)));
    puts("Vulkan adapter: API version filter passed");

    VkPhysicalDeviceProperties ok_mali = {.vendorID = 0x13B5, .driverVersion = 38u << 22};
    strcpy(ok_mali.deviceName, "Mali-G78");
    assert(verified_arm_int64_driver(&ok_mali) == 1);
    VkPhysicalDeviceProperties other_gpu = ok_mali;
    strcpy(other_gpu.deviceName, "Mali-G77");
    assert(verified_arm_int64_driver(&other_gpu) == 0);
    VkPhysicalDeviceProperties other_drv = ok_mali;
    other_drv.driverVersion = 32u << 22;
    assert(verified_arm_int64_driver(&other_drv) == 0);
    VkPhysicalDeviceProperties other_vendor = ok_mali;
    other_vendor.vendorID = 0x5143;
    assert(verified_arm_int64_driver(&other_vendor) == 0);
    VkPhysicalDeviceProperties g68 = ok_mali;
    strcpy(g68.deviceName, "Mali-G68");
    assert(verified_mali_g68_driver(&g68) == 0); // r38p0
    g68.driverVersion = 0x9801000;
    assert(verified_mali_g68_driver(&g68) == 1);
    assert(verified_mali_g68_driver(&ok_mali) == 0);
    puts("Vulkan adapter: verified ARM int64 driver filter passed");

    VkPhysicalDeviceProperties ok_maleoon = {.vendorID = 0x19e5, .driverVersion = 0xfc9172c4u};
    strcpy(ok_maleoon.deviceName, "Maleoon 920");
    assert(verified_maleoon_driver(&ok_maleoon) == 1);
    VkPhysicalDeviceProperties other_m_gpu = ok_maleoon;
    strcpy(other_m_gpu.deviceName, "Maleoon 910");
    assert(verified_maleoon_driver(&other_m_gpu) == 0);
    VkPhysicalDeviceProperties other_m_drv = ok_maleoon;
    other_m_drv.driverVersion = 0xfc9172c5u;
    assert(verified_maleoon_driver(&other_m_drv) == 0);
    VkPhysicalDeviceProperties other_m_vendor = ok_maleoon;
    other_m_vendor.vendorID = 0x13B5;
    assert(verified_maleoon_driver(&other_m_vendor) == 0);

    // Maleoon SPIR-V *ArrayDynamicIndexing capability strip: removes caps 28..31 only in the
    // capability section, preserves other caps and module body, and returns NULL when unneeded.
    {
        const uint32_t clean_spv[] = {
            0x07230203u, 0x00010500u, 0, 10, 0,
            (2u << 16) | 17u, 1u,   // OpCapability Shader
            (2u << 16) | 17u, 11u,  // OpCapability Int64
            (3u << 16) | 14u, 0u, 1u, // OpMemoryModel Logical GLSL450
        };
        size_t out_n = 0;
        assert(strip_dyn_index_caps_spirv(clean_spv, sizeof clean_spv / 4, &out_n) == NULL);

        const uint32_t dirty_spv[] = {
            0x07230203u, 0x00010500u, 0, 10, 0,
            (2u << 16) | 17u, 1u,   // OpCapability Shader (keep)
            (2u << 16) | 17u, 28u,  // UniformBufferArrayDynamicIndexing (strip)
            (2u << 16) | 17u, 29u,  // SampledImageArrayDynamicIndexing (strip)
            (2u << 16) | 17u, 11u,  // Int64 (keep)
            (2u << 16) | 17u, 30u,  // StorageBufferArrayDynamicIndexing (strip)
            (2u << 16) | 17u, 31u,  // StorageImageArrayDynamicIndexing (strip)
            (3u << 16) | 14u, 0u, 1u, // OpMemoryModel
            // Body word that happens to look like OpCapability 28 must stay untouched.
            (2u << 16) | 17u, 28u,
        };
        uint32_t* stripped = strip_dyn_index_caps_spirv(dirty_spv, sizeof dirty_spv / 4, &out_n);
        assert(stripped != NULL);
        assert(out_n == sizeof dirty_spv / 4 - 8);
        assert(stripped[5] == ((2u << 16) | 17u) && stripped[6] == 1u);
        assert(stripped[7] == ((2u << 16) | 17u) && stripped[8] == 11u);
        assert(stripped[9] == ((3u << 16) | 14u));
        assert(stripped[12] == ((2u << 16) | 17u) && stripped[13] == 28u);
        free(stripped);
    }
    puts("Vulkan adapter: Maleoon 920 driver filter and SPIR-V cap strip passed");

    // Maleoon NoPerspective InterpolateAtOffset lowering: the op becomes the input as loaded
    // plus its derivatives times (pixel centre - FragCoord + offset), with a FragCoord input
    // declared, decorated and listed in the fragment interface; the module's own vec2, vec4 and
    // result id are kept. An input without NoPerspective is left alone.
    {
#define I(n, op) ((uint32_t)(n) << 16 | (op))
        // %1 GLSL.std.450, %2 main, %3 v (NoPerspective input), %4 o, %5 void, %6 fn, %7 float,
        // %8 vec4, %9 vec2, %10 *Input vec4, %11 *Output vec4, %12 0.0, %13 vec2(0), %14 label,
        // %15 the interpolated value.
        uint32_t module[] = {
            0x07230203u, 0x00010000u, 0, 16, 0,
            I(2, 17), 1,                                           // OpCapability Shader
            I(2, 17), 52,                                          // OpCapability InterpolationFunction
            I(6, 11), 1, 0x4C534C47u, 0x6474732Eu, 0x3035342Eu, 0, // %1 = OpExtInstImport "GLSL.std.450"
            I(3, 14), 0, 1,                                        // OpMemoryModel Logical GLSL450
            I(7, 15), 4, 2, 0x6E69616Du, 0, 3, 4,                  // OpEntryPoint Fragment %2 "main" %3 %4
            I(3, 16), 2, 7,                                        // OpExecutionMode %2 OriginUpperLeft
            I(4, 71), 3, 30, 0,                                    // OpDecorate %3 Location 0
            I(3, 71), 3, 13,                                       // OpDecorate %3 NoPerspective
            I(4, 71), 4, 30, 0,                                    // OpDecorate %4 Location 0
            I(2, 19), 5,                                           // %5 = OpTypeVoid
            I(3, 33), 6, 5,                                        // %6 = OpTypeFunction %5
            I(3, 22), 7, 32,                                       // %7 = OpTypeFloat 32
            I(4, 23), 8, 7, 4,                                     // %8 = OpTypeVector %7 4
            I(4, 23), 9, 7, 2,                                     // %9 = OpTypeVector %7 2
            I(4, 32), 10, 1, 8,                                    // %10 = OpTypePointer Input %8
            I(4, 32), 11, 3, 8,                                    // %11 = OpTypePointer Output %8
            I(4, 59), 10, 3, 1,                                    // %3 = OpVariable %10 Input
            I(4, 59), 11, 4, 3,                                    // %4 = OpVariable %11 Output
            I(4, 43), 7, 12, 0,                                    // %12 = OpConstant %7 0.0
            I(5, 44), 9, 13, 12, 12,                               // %13 = OpConstantComposite %9 %12 %12
            I(5, 54), 5, 2, 0, 6,                                  // %2 = OpFunction %5 None %6
            I(2, 248), 14,                                         // %14 = OpLabel
            I(7, 12), 8, 15, 1, 78, 3, 13,                         // %15 = OpExtInst %8 %1 InterpolateAtOffset %3 %13
            I(3, 62), 4, 15,                                       // OpStore %4 %15
            I(1, 253),                                             // OpReturn
            I(1, 56),                                              // OpFunctionEnd
        };
        const size_t words = sizeof module / 4;
        size_t out_n = 0;
        uint32_t* lowered = lower_np_interpolate_at_offset(module, words, &out_n);
        assert(lowered && out_n > words);
        assert(lowered[0] == module[0] && lowered[3] > module[3]);
        uint32_t frag_coord = 0, new_vectors = 0, dpdx = 0, dpdy = 0, fract = 0, interface_has = 0;
        uint32_t defines_result = 0, offsets_used = 0, loads_v = 0;
        size_t i = 5;
        for (; i < out_n; i += lowered[i] >> 16) {
            const uint32_t* w = lowered + i;
            uint32_t n = w[0] >> 16, op = w[0] & 0xffff;
            assert(n && i + n <= out_n);
            if (op == 71 && n == 4 && w[2] == 11 && w[3] == 15) frag_coord = w[1];
            if (op == 23) new_vectors++;
            if (op == 12) {
                assert(w[4] != 78);  // no InterpolateAtOffset left
                fract += w[4] == 10;
            }
            dpdx += op == 207;
            dpdy += op == 208;
            if (op == 129 && w[2] == 15) defines_result = w[1] == 8;
            if (op == 129) offsets_used += w[3] == 13 || w[4] == 13;
            if (op == 61 && w[3] == 3) loads_v = w[1] == 8;
        }
        assert(i == out_n);
        assert(frag_coord >= 16 && frag_coord < lowered[3]);
        for (i = 5; i < out_n; i += lowered[i] >> 16)
            if ((lowered[i] & 0xffff) == 15)
                for (uint32_t k = 5; k < (lowered[i] >> 16); k++) interface_has |= lowered[i + k] == frag_coord;
        assert(interface_has);
        assert(new_vectors == 2);  // the module's own vec4 and vec2, none added
        assert(dpdx == 1 && dpdy == 1 && fract == 1 && defines_result && offsets_used == 1 && loads_v);
        free(lowered);

        // Without NoPerspective the driver's own InterpolateAtOffset stays.
        uint32_t smooth[sizeof module / 4];
        memcpy(smooth, module, sizeof module);
        for (i = 5; i < words; i += smooth[i] >> 16)
            if (smooth[i] == I(3, 71) && smooth[i + 2] == 13) smooth[i + 2] = 0 /* RelaxedPrecision */;
        assert(lower_np_interpolate_at_offset(smooth, words, &out_n) == NULL);

        // Centroid or Sample as well: loaded elsewhere than FragCoord says, also left alone.
        // (The output's Location decoration, four words, becomes the input's decoration and
        // an OpNop.)
        for (uint32_t dec = 16; dec <= 17; ++dec) {
            uint32_t elsewhere[sizeof module / 4];
            memcpy(elsewhere, module, sizeof module);
            for (i = 5; i < words; i += elsewhere[i] >> 16)
                if (elsewhere[i] == I(4, 71) && elsewhere[i + 1] == 4) {
                    elsewhere[i] = I(3, 71);
                    elsewhere[i + 1] = 3;
                    elsewhere[i + 2] = dec;
                    elsewhere[i + 3] = I(1, 0);
                    break;
                }
            assert(lower_np_interpolate_at_offset(elsewhere, words, &out_n) == NULL);
        }
#undef I
    }
    puts("Vulkan adapter: Maleoon 920 NoPerspective InterpolateAtOffset lowering passed");

    // Deferred pipeline compilation failure: suppress draws and propagate via EndCommandBuffer.
    {
        Device fdev = {
            .CreateGraphicsPipelines = fail_compile,
            .CmdBindPipeline = rec_bind,
            .CmdDraw = rec_draw,
            .EndCommandBuffer = ok_end,
        };
        VkPipelineRasterizationStateCreateInfo raster = {0};
        Pipe fpipe = {.magic = PIPE_MAGIC, .device = &fdev, .dynamic = D_CULL, .lock = PTHREAD_MUTEX_INITIALIZER};
        fpipe.info.pRasterizationState = &raster;
        map_put(&pipes, H(&fpipe), &fpipe);
        Command* fcmd = calloc(1, sizeof *fcmd);
        fcmd->device = &fdev;
        VkCommandBuffer fcb = (VkCommandBuffer)fcmd;
        map_put(&commands, H(fcb), fcmd);
        // Case 1: initial variant compilation fails -> 0 draws, EndCommandBuffer returns error.
        fail_mode = 1;
        draws_seen = binds_seen = 0;
        reset_state(fcmd);
        CmdBindPipeline(fcb, VK_PIPELINE_BIND_POINT_GRAPHICS, (VkPipeline)(uintptr_t)&fpipe);
        CmdDraw(fcb, 3, 1, 0, 0);
        assert(draws_seen == 0 && binds_seen == 0);
        assert(EndCommandBuffer(fcb) != VK_SUCCESS);
        // Case 2: first variant succeeds, second fails -> only 1 draw, EndCommandBuffer returns error.
        fail_mode = 2;
        draws_seen = binds_seen = 0;
        reset_state(fcmd);
        CmdBindPipeline(fcb, VK_PIPELINE_BIND_POINT_GRAPHICS, (VkPipeline)(uintptr_t)&fpipe);
        CmdDraw(fcb, 3, 1, 0, 0);
        assert(draws_seen == 1 && binds_seen == 1);
        CmdSetCullMode(fcb, VK_CULL_MODE_BACK_BIT);
        CmdDraw(fcb, 3, 1, 0, 0);
        assert(draws_seen == 1 && binds_seen == 1);
        assert(EndCommandBuffer(fcb) != VK_SUCCESS);
        for (Variant* v = fpipe.variants; v;) {
            Variant* next = v->next;
            free(v);
            v = next;
        }
        map_take(&pipes, H(&fpipe));
        forget_command(fcb);
        puts("Vulkan adapter: deferred pipeline failure suppression passed");
    }

    // Workgroup zero-initialization: preserve when native, emit OpStore + OpControlBarrier when emulated.
    {
        const uint32_t mod[] = {
            0x07230203u, 0x00010500u, 0u, 20u, 0u,
            (2u << 16) | 17u, 1u,                       // OpCapability Shader
            (5u << 16) | 15u, 5u, 10u, 0x6e69616du, 0u, // OpEntryPoint GLCompute %10 "main"
            (4u << 16) | 21u, 1u, 32u, 0u,              // OpTypeInt %1 32 0
            (3u << 16) | 46u, 1u, 2u,                   // OpConstantNull %1 %2
            (4u << 16) | 32u, 3u, 4u, 1u,               // OpTypePointer %3 Workgroup %1
            (5u << 16) | 59u, 3u, 4u, 4u, 2u,           // OpVariable %3 %4 Workgroup %2
            (2u << 16) | 19u, 5u,                       // OpTypeVoid %5
            (3u << 16) | 33u, 6u, 5u,                   // OpTypeFunction %6 %5
            (4u << 16) | 32u, 7u, 7u, 1u,               // OpTypePointer %7 Function %1
            (5u << 16) | 54u, 5u, 10u, 0u, 6u,          // OpFunction %5 %10 None %6
            (2u << 16) | 248u, 11u,                     // OpLabel %11
            (4u << 16) | 59u, 7u, 12u, 7u,              // OpVariable %7 %12 Function
            (1u << 16) | 253u,                          // OpReturn
            (1u << 16) | 56u,                           // OpFunctionEnd
        };
        size_t nw = 0;
        uint32_t* kept = rewrite_spirv(mod, sizeof mod / 4, &nw, 1);
        assert(kept != NULL);
        int found_init_var = 0;
        for (size_t i = 5; i < nw; i += kept[i] >> 16)
            if ((kept[i] & 0xffff) == 59 && (kept[i] >> 16) == 5 && kept[i + 2] == 4 && kept[i + 4] == 2)
                found_init_var = 1;
        assert(found_init_var);
        free(kept);

        uint32_t* emu = rewrite_spirv(mod, sizeof mod / 4, &nw, 0);
        assert(emu != NULL);
        int stripped_var = 0, saw_fn_var = 0, saw_branch_cond = 0, saw_store = 0, saw_barrier = 0;
        for (size_t i = 5; i < nw; i += emu[i] >> 16) {
            uint32_t op = emu[i] & 0xffff, len = emu[i] >> 16;
            if (op == 59 && emu[i + 2] == 4) {
                assert(len == 4);
                stripped_var = 1;
            } else if (op == 59 && emu[i + 2] == 12) {
                assert(!saw_branch_cond && !saw_store && !saw_barrier);
                saw_fn_var = 1;
            } else if (op == 250) {
                assert(saw_fn_var && !saw_store);
                saw_branch_cond = 1;
            } else if (op == 62 && emu[i + 1] == 4 && emu[i + 2] == 2) {
                assert(saw_branch_cond && !saw_barrier);
                saw_store = 1;
            } else if (op == 224) {
                assert(saw_store);
                saw_barrier = 1;
            }
        }
        assert(stripped_var && saw_fn_var && saw_branch_cond && saw_store && saw_barrier);
        free(emu);
        puts("Vulkan adapter: workgroup zero-initialization rewrite passed");
    }

    // GetInstanceProcAddr discovers physical devices lazily so early lookups before
    // EnumeratePhysicalDevices still adapt Vulkan 1.1/1.2 while passing Vulkan 1.3 through.
    {
        setenv("IDROID_VULKAN_ADAPT", "1", 1);
        PFN_vkGetInstanceProcAddr saved_gipa = next_gipa;
        next_gipa = stub_gipa;

        stub_pd_api = VK_API_VERSION_1_3;
        Instance* unadapted = calloc(1, sizeof *unadapted);
        unadapted->handle = (VkInstance)(uintptr_t)0x3001;
        unadapted->gipa = stub_gipa;
        unadapted->has_adapted = -1;
        unadapted->EnumeratePhysicalDevices = stub_enum_pd;
        unadapted->GetPhysicalDeviceProperties = stub_pd_props;
        unadapted->EnumerateDeviceExtensionProperties = stub_enum_dev_exts;
        map_put(&instances, H(unadapted->handle), unadapted);
        assert(GetInstanceProcAddr(unadapted->handle, "vkQueueSubmit2") == dummy_next_fn);
        assert(__atomic_load_n(&unadapted->has_adapted, __ATOMIC_RELAXED) == 0);

        stub_pd_api = VK_API_VERSION_1_2;
        Instance* adapted_in = calloc(1, sizeof *adapted_in);
        adapted_in->handle = (VkInstance)(uintptr_t)0x3002;
        adapted_in->gipa = stub_gipa;
        adapted_in->has_adapted = -1;
        adapted_in->EnumeratePhysicalDevices = stub_enum_pd;
        adapted_in->GetPhysicalDeviceProperties = stub_pd_props;
        adapted_in->EnumerateDeviceExtensionProperties = stub_enum_dev_exts;
        map_put(&instances, H(adapted_in->handle), adapted_in);
        assert(GetInstanceProcAddr(adapted_in->handle, "vkQueueSubmit2") ==
               (PFN_vkVoidFunction)QueueSubmit2);
        assert(__atomic_load_n(&adapted_in->has_adapted, __ATOMIC_RELAXED) == 1);

        // Failed or incomplete discovery must not cache 0 or expose an unsafe wrapper.
        stub_enum_result = VK_INCOMPLETE;
        Instance* failed_probe = calloc(1, sizeof *failed_probe);
        failed_probe->handle = (VkInstance)(uintptr_t)0x3003;
        failed_probe->gipa = stub_gipa;
        failed_probe->has_adapted = -1;
        failed_probe->EnumeratePhysicalDevices = stub_enum_pd;
        failed_probe->GetPhysicalDeviceProperties = stub_pd_props;
        map_put(&instances, H(failed_probe->handle), failed_probe);
        assert(GetInstanceProcAddr(failed_probe->handle, "vkQueueSubmit2") == NULL);
        assert(__atomic_load_n(&failed_probe->has_adapted, __ATOMIC_RELAXED) == -1);
        stub_enum_result = VK_SUCCESS;

        // Device-list VK_INCOMPLETE retries and recovers without caching a stale failure.
        stub_incomplete_list_once = 1;
        stub_pd_api = VK_API_VERSION_1_3;
        assert(GetInstanceProcAddr(failed_probe->handle, "vkQueueSubmit2") == dummy_next_fn);
        assert(__atomic_load_n(&failed_probe->has_adapted, __ATOMIC_RELAXED) == 0);

        // Maleoon 920 (Vulkan 1.3): both instance-level and device-level vkCreateShaderModule
        // lookups receive the device-aware wrapper, while unrelated 1.3 functions and unaffected
        // 1.3 devices pass straight through to the driver.
        stub_pd_api = VK_API_VERSION_1_3;
        stub_pd_vendor = 0x19e5;
        stub_pd_driver = 0xfc9172c4u;
        stub_pd_name = "Maleoon 920";
        Instance* maleoon_in = calloc(1, sizeof *maleoon_in);
        maleoon_in->handle = (VkInstance)(uintptr_t)0x3004;
        maleoon_in->gipa = stub_gipa;
        maleoon_in->has_adapted = -1;
        maleoon_in->EnumeratePhysicalDevices = stub_enum_pd;
        maleoon_in->GetPhysicalDeviceProperties = stub_pd_props;
        maleoon_in->EnumerateDeviceExtensionProperties = stub_enum_dev_exts;
        map_put(&instances, H(maleoon_in->handle), maleoon_in);
        assert(GetInstanceProcAddr(maleoon_in->handle, "vkCreateShaderModule") ==
               (PFN_vkVoidFunction)CreateShaderModule);
        assert(GetInstanceProcAddr(maleoon_in->handle, "vkQueueSubmit2") == dummy_next_fn);
        assert(__atomic_load_n(&maleoon_in->has_adapted, __ATOMIC_RELAXED) == 0);
        assert(__atomic_load_n(&maleoon_in->has_maleoon_caps, __ATOMIC_RELAXED) == 1);

        // Unaffected Vulkan 1.3 instance must pass vkCreateShaderModule straight through.
        assert(GetInstanceProcAddr(unadapted->handle, "vkCreateShaderModule") == dummy_next_fn);

        // Device-level lookup matches on Maleoon 920 and passes through on unaffected 1.3 devices.
        Physical maleoon_phys = {.instance = maleoon_in, .adapted = 0, .strip_dyn_index_caps = 1};
        Device maleoon_dev = {.handle = (VkDevice)(uintptr_t)0x4001, .physical = &maleoon_phys, .gdpa = stub_gdpa};
        Physical other_phys = {.instance = unadapted, .adapted = 0, .strip_dyn_index_caps = 0};
        Device other_dev = {.handle = (VkDevice)(uintptr_t)0x4002, .physical = &other_phys, .gdpa = stub_gdpa};
        map_put(&devices, H(maleoon_dev.handle), &maleoon_dev);
        map_put(&devices, H(other_dev.handle), &other_dev);
        assert(GetDeviceProcAddr(maleoon_dev.handle, "vkCreateShaderModule") ==
               (PFN_vkVoidFunction)CreateShaderModule);
        assert(GetDeviceProcAddr(other_dev.handle, "vkCreateShaderModule") == dummy_next_fn);
        map_take(&devices, H(maleoon_dev.handle));
        map_take(&devices, H(other_dev.handle));
        map_take(&instances, H(maleoon_in->handle));
        free(maleoon_in);

        // Mali-G68 r38p1 (Vulkan 1.3): the raster order extension is listed under its EXT name
        // too and enabled under ARM's, and shaderInt64 is not asked of the driver.
        stub_pd_vendor = 0x13B5;
        stub_pd_driver = 0x9801000;
        stub_pd_name = "Mali-G68";
        Instance g68_in = {.gipa = stub_gipa,
                           .GetPhysicalDeviceProperties = stub_pd_props,
                           .EnumerateDeviceExtensionProperties = g68_enum_dev_exts,
                           .CreateDevice = g68_create_device};
        VkPhysicalDevice g68_pd = (VkPhysicalDevice)(uintptr_t)0x5001;
        Physical* g68_phys = learn_physical(&g68_in, g68_pd);
        assert(!g68_phys->adapted && g68_phys->int64 && g68_phys->raster_order_arm);
        VkExtensionProperties listed[2];
        uint32_t nlisted = 2;
        assert(EnumerateDeviceExtensionProperties(g68_pd, NULL, &nlisted, listed) == VK_SUCCESS);
        assert(nlisted == 2 && !strcmp(listed[1].extensionName, RASTER_ORDER_EXT));
        VkPhysicalDeviceFeatures2 want = {VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2};
        want.features.shaderInt64 = want.features.shaderInt16 = VK_TRUE;
        const char* want_exts[] = {"VK_KHR_swapchain", RASTER_ORDER_EXT};
        VkDeviceCreateInfo g68_info = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &want};
        g68_info.enabledExtensionCount = 2;
        g68_info.ppEnabledExtensionNames = want_exts;
        VkDevice g68_dev;
        assert(CreateDevice(g68_pd, &g68_info, NULL, &g68_dev) == VK_SUCCESS);
        assert(want.features.shaderInt64 && want_exts[1] == RASTER_ORDER_EXT);
        free(map_take(&devices, H(g68_dev)));
        map_take(&physicals, H(g68_pd));
        free(g68_phys->exts);
        free(g68_phys);
        stub_pd_vendor = 0;
        stub_pd_driver = 0;
        stub_pd_name = NULL;

        map_take(&instances, H(failed_probe->handle));
        free(failed_probe);
        map_take(&instances, H(unadapted->handle));
        map_take(&instances, H(adapted_in->handle));
        free(unadapted);
        free(adapted_in);
        next_gipa = saved_gipa;
        puts("Vulkan adapter: GetInstanceProcAddr device wrapper gating passed");
    }
}
