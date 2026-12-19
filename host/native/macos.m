#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

bool vnc_request_screen(void) { return CGRequestScreenCaptureAccess(); }
bool vnc_screen_allowed(void) { return CGPreflightScreenCaptureAccess(); }
bool vnc_input_allowed(void) { return CGPreflightPostEventAccess(); }
bool vnc_request_input(void) { return CGRequestPostEventAccess(); }
uint32_t vnc_display(void) { return CGMainDisplayID(); }

void vnc_dimensions(uint32_t display, size_t *width, size_t *height) {
    *width = CGDisplayPixelsWide(display);
    *height = CGDisplayPixelsHigh(display);
}

bool vnc_capture(uint32_t displayID, size_t width, size_t height, uint8_t *rgba) {
    @autoreleasepool {
        if (CGMainDisplayID() != displayID || !CGPreflightScreenCaptureAccess()) {
            return false;
        }
        if (@available(macOS 14.0, *)) {
            dispatch_semaphore_t ready = dispatch_semaphore_create(0);
            __block id capturedImage = nil;
            [SCShareableContent getShareableContentWithCompletionHandler:
                ^(SCShareableContent *content, NSError *error) {
                    (void)error;
                    for (SCDisplay *display in content.displays) {
                        if (display.displayID != displayID) continue;
                        SCContentFilter *filter =
                            [[SCContentFilter alloc] initWithDisplay:display excludingWindows:@[]];
                        SCStreamConfiguration *configuration = [SCStreamConfiguration new];
                        configuration.width = width;
                        configuration.height = height;
                        configuration.showsCursor = YES;
                        [SCScreenshotManager captureImageWithFilter:filter
                            configuration:configuration completionHandler:^(CGImageRef image, NSError *failure) {
                                (void)failure;
                                capturedImage = (__bridge id)image;
                                dispatch_semaphore_signal(ready);
                            }];
                        return;
                    }
                    dispatch_semaphore_signal(ready);
                }];
            if (dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC))
                || !capturedImage) return false;
            CGColorSpaceRef space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
            if (!space) return false;
            CGContextRef canvas = CGBitmapContextCreate(rgba, width, height, 8, width * 4, space,
                kCGBitmapByteOrder32Big | kCGImageAlphaNoneSkipLast);
            CGColorSpaceRelease(space);
            if (!canvas) return false;
            CGContextDrawImage(canvas, CGRectMake(0, 0, width, height), (__bridge CGImageRef)capturedImage);
            CGContextRelease(canvas);
            for (size_t i = 3; i < width * height * 4; i += 4) rgba[i] = 255;
            return true;
        }
        return false;
    }
}

static CGPoint position(uint32_t display, uint16_t x, uint16_t y) {
    CGRect bounds = CGDisplayBounds(display);
    return CGPointMake(bounds.origin.x + (bounds.size.width - 1) * x / 10000.0,
        bounds.origin.y + (bounds.size.height - 1) * y / 10000.0);
}

static void post(CGEventRef event, uint64_t flags) {
    if (event) {
        CGEventSetFlags(event, flags);
        CGEventPost(kCGHIDEventTap, event);
        CFRelease(event);
    }
}

void vnc_mouse(uint32_t display, uint16_t x, uint16_t y, uint8_t button, uint8_t action,
               uint64_t flags, int64_t clicks) {
    const CGEventType down[] = {kCGEventLeftMouseDown, kCGEventRightMouseDown, kCGEventOtherMouseDown};
    const CGEventType up[] = {kCGEventLeftMouseUp, kCGEventRightMouseUp, kCGEventOtherMouseUp};
    const CGEventType drag[] = {kCGEventLeftMouseDragged, kCGEventRightMouseDragged, kCGEventOtherMouseDragged};
    CGEventType type = kCGEventMouseMoved;
    if (action == 1) type = down[button];
    if (action == 2) type = up[button];
    if (action == 3) type = drag[button];
    CGEventRef event = CGEventCreateMouseEvent(NULL, type, position(display, x, y), button);
    if (event && (action == 1 || action == 2)) {
        CGEventSetIntegerValueField(event, kCGMouseEventClickState, clicks);
    }
    post(event, flags);
}

void vnc_wheel(uint32_t display, uint16_t x, uint16_t y, int16_t dx, int16_t dy, uint64_t flags) {
    CGEventRef event = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitPixel, 2, -dy, -dx);
    if (event) CGEventSetLocation(event, position(display, x, y));
    post(event, flags);
}

void vnc_key(uint16_t key, bool down, uint64_t flags, bool modifier) {
    CGEventRef event = CGEventCreateKeyboardEvent(NULL, key, down);
    if (event && modifier) CGEventSetType(event, kCGEventFlagsChanged);
    post(event, flags);
}
