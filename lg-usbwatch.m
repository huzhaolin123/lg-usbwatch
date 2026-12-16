/*
 * lg-usbwatch - LinkGauge macOS USB 硬件事件助手
 *
 * 用 IOKit 的 IOServiceAddMatchingNotification 监听 USB 设备的到达/移除，
 * 经 stdout 把事件推给 Electron 主进程。协议与 Windows 常驻 worker 完全一致：
 *
 *   ##LGDIAG usbwatch=ok|err <detail>   启动自检结果（只发一次）
 *   ##LGEVT <base64 JSON>               设备事件，JSON 形如
 *                                       {"dw":32768,"name":"USB\\VID_xxxx&PID_yyyy\\...","ms":<ms>}
 *                                       dw: 0x8000=DBT_DEVICEARRIVAL 0x8004=DBT_DEVICEREMOVECOMPLETE
 *
 * stdin 关闭（父进程退出）即自行退出，不留孤儿进程。
 *
 * 编译（见 build.sh）：
 *   clang -O2 -fobjc-arc -framework Foundation -framework IOKit \
 *         -o lg-usbwatch lg-usbwatch.m
 *
 * 为什么两个 class 都注册：
 *   10.15+ 的 USB 栈用 IOUSBHostDevice，老栈用 IOUSBDevice。两都注册才能覆盖
 *   新旧系统；同一物理设备可能被两个 class 各报一次，去重逻辑见 Seen 表。
 */

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
// 刻意不 include IOUSBLib.h / IOUSBHostDevice.h：IOServiceMatching() 接受类名字符串，
// 用字面量 "IOUSBDevice" / "IOUSBHostDevice" 即可，避免不同 SDK 版本头文件缺失/废弃告警导致编译失败。
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const uint32_t LG_ARRIVAL = 0x8000;    // DBT_DEVICEARRIVAL
static const uint32_t LG_REMOVE  = 0x8004;    // DBT_DEVICEREMOVECOMPLETE

static CFRunLoopRef gRunLoop = NULL;
static NSMutableDictionary<NSString *, NSNumber *> *gSeen = nil;   // key -> 上次上报的毫秒时间戳
static const NSTimeInterval kDedupeWindowMs = 400;                 // 同一设备 400ms 内的重复事件折叠

static void LGDiag(NSString *s) {
    fprintf(stdout, "##LGDIAG %s\n", [s UTF8String]);
    fflush(stdout);
}

// 把事件 JSON 用 base64 包成 ##LGEVT 一行写 stdout。
// 用 base64 是为了和 Windows worker 的协议一致：事件名里可能出现换行、反斜杠、非 ASCII。
static void LGEmit(uint32_t dw, NSString *name) {
    uint64_t ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
    NSDictionary *obj = @{ @"dw": @(dw),
                           @"name": name ?: @"",
                           @"ms": @(ms) };
    NSError *err = nil;
    NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (!json) return;
    NSString *b64 = [json base64EncodedStringWithOptions:0];
    fprintf(stdout, "##LGEVT %s\n", [b64 UTF8String]);
    fflush(stdout);
}

// 从 io_service_t 里取设备身份名。优先 VID/PID + 产品名，取不到退回 class/路径。
// 产出的字符串刻意包含 "VID_xxxx"，好让主进程 onUsbWorkerEvent 的 looksUsb 正则命中。
static NSString *LGDeviceName(io_service_t dev) {
    UInt32 vid = 0, pid = 0;
    CFNumberRef nv = (CFNumberRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("idVendor"), kCFAllocatorDefault, 0);
    if (nv) { CFNumberGetValue(nv, kCFNumberSInt32Type, &vid); CFRelease(nv); }
    CFNumberRef np = (CFNumberRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("idProduct"), kCFAllocatorDefault, 0);
    if (np) { CFNumberGetValue(np, kCFNumberSInt32Type, &pid); CFRelease(np); }

    NSString *product = @"";
    CFStringRef ns = (CFStringRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("USB Product Name"), kCFAllocatorDefault, 0);
    if (!ns) ns = (CFStringRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("USB Vendor Name"), kCFAllocatorDefault, 0);
    if (ns) { product = (__bridge_transfer NSString *)ns; }

    if (vid || pid) {
        return [NSString stringWithFormat:@"USB\\VID_%04X&PID_%04X\\%@", vid, pid, product];
    }
    if ([product length]) return [NSString stringWithFormat:@"USB#%@", product];

    char path[512] = {0};
    if (IORegistryEntryGetPath(dev, kIOServicePlane, path) == KERN_SUCCESS) {
        return [NSString stringWithFormat:@"USBROOT#%s", path];
    }
    return @"USB#unknown";
}

// 同一个物理设备插拔会连发多个 IOKit 通知（设备节点 + 接口节点 + Hub 节点），
// 按 registry entry ID 做短窗口去重；另加一层按身份名去重，覆盖 entry ID 变化的情形。
static BOOL LGShouldEmit(io_service_t dev, uint64_t nowMs) {
    uint64_t entryId = 0;
    IORegistryEntryGetRegistryEntryID(dev, &entryId);
    NSString *k1 = [NSString stringWithFormat:@"id:%llu", (unsigned long long)entryId];
    NSString *k2 = [NSString stringWithFormat:@"nm:%@", LGDeviceName(dev)];

    BOOL dup = NO;
    for (NSString *k in @[k1, k2]) {
        NSNumber *last = gSeen[k];
        if (last && (nowMs - [last unsignedLongLongValue]) < kDedupeWindowMs) { dup = YES; break; }
    }
    NSNumber *stamp = @(nowMs);
    gSeen[k1] = stamp;
    gSeen[k2] = stamp;

    // 顺手清掉过期条目，避免长时间运行后字典无限增长
    if ([gSeen count] > 128) {
        NSMutableArray *dead = [NSMutableArray array];
        for (NSString *k in gSeen) {
            if ((nowMs - [gSeen[k] unsignedLongLongValue]) > 5000) [dead addObject:k];
        }
        [gSeen removeObjectsForKeys:dead];
    }
    return !dup;
}

static void LGOnArrive(void *refcon, io_iterator_t iterator) {
    io_object_t obj;
    while ((obj = IOIteratorNext(iterator))) {
        uint64_t ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        if (LGShouldEmit(obj, ms)) LGEmit(LG_ARRIVAL, LGDeviceName(obj));
        IOObjectRelease(obj);
    }
}

static void LGOnRemove(void *refcon, io_iterator_t iterator) {
    io_object_t obj;
    while ((obj = IOIteratorNext(iterator))) {
        uint64_t ms = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
        // 移除时设备属性往往已不可读，用空名也没关系：主进程看到 dw=0x8004
        // 就会走一次指纹比对确认，不需要精确的设备名。
        NSString *name = LGDeviceName(obj);
        if (LGShouldEmit(obj, ms)) LGEmit(LG_REMOVE, name);
        IOObjectRelease(obj);
    }
}

// 注册一套 class 的到达/移除通知。注意 IOServiceAddMatchingNotification 会消耗
// matching dictionary 的一个引用，所以每注册一次都要重新 IOServiceMatching()。
static BOOL LGRegisterClass(const char *cls, IONotificationPortRef port) {
    CFMutableDictionaryRef m1 = IOServiceMatching(cls);
    if (!m1) return NO;
    io_iterator_t itArrive = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceAddMatchingNotification(
        port, kIOFirstMatchNotification, m1, LGOnArrive, NULL, &itArrive);
    if (kr != KERN_SUCCESS) return NO;

    // 关键：注册后必须把迭代器排空，否则后续通知不会投递。
    // 排空时不要发事件——这些是当前已在线设备，不是刚插上的。
    io_object_t obj;
    while ((obj = IOIteratorNext(itArrive))) IOObjectRelease(obj);

    CFMutableDictionaryRef m2 = IOServiceMatching(cls);
    if (!m2) return NO;
    io_iterator_t itRemove = IO_OBJECT_NULL;
    kr = IOServiceAddMatchingNotification(
        port, kIOTerminatedNotification, m2, LGOnRemove, NULL, &itRemove);
    if (kr != KERN_SUCCESS) return NO;
    while ((obj = IOIteratorNext(itRemove))) IOObjectRelease(obj);

    return YES;
}

// stdin Reader：父进程（Electron）退出 → stdin 关闭 → 停 run loop → 进程退出。
// 用 pthread 而不是 dispatch_source，少依赖一层，Xcode CLT 精简安装也能编。
static void *LGStdinWatch(void *arg) {
    (void)arg;
    int c;
    while ((c = getchar()) != EOF) {
        // 支持一个 PING 命令，方便验证脚本确认助手活着
        if (c == 'P') {
            char rest[3] = {0};
            if (fgets(rest, sizeof(rest), stdin) && strncmp(rest, "ING", 3) == 0) {
                fprintf(stdout, "##LGPONG\n");
                fflush(stdout);
            }
        }
    }
    if (gRunLoop) CFRunLoopStop(gRunLoop);
    return NULL;
}

int main(int argc, const char *argv[]) {
    (void)argc; (void)argv;
    @autoreleasepool {
        gSeen = [NSMutableDictionary dictionary];

        // kIOMasterPortDefault 在 macOS 12+ 标为 deprecated，但所有版本都可用。
        // 编译脚本加了 -Wno-deprecated-declarations 抑制该警告（不影响功能）。
        mach_port_t master = kIOMasterPortDefault;
        IONotificationPortRef port = IONotificationPortCreate(master);
        if (!port) { LGDiag(@"usbwatch=err IONotificationPortCreate failed"); return 1; }

        CFRunLoopSourceRef src = IONotificationPortGetRunLoopSource(port);
        gRunLoop = CFRunLoopGetCurrent();
        CFRunLoopAddSource(gRunLoop, src, kCFRunLoopDefaultMode);

        // 新 USB 栈(10.15+) + 旧栈都注册；只要有一个成功就算可用。
        BOOL okHost = LGRegisterClass("IOUSBHostDevice", port);
        BOOL okLegacy = LGRegisterClass("IOUSBDevice", port);
        if (!okHost && !okLegacy) {
            LGDiag(@"usbwatch=err IOServiceAddMatchingNotification failed");
            return 1;
        }
        LGDiag([NSString stringWithFormat:@"usbwatch=ok host=%d legacy=%d", okHost, okLegacy]);

        pthread_t tid;
        if (pthread_create(&tid, NULL, LGStdinWatch, NULL) == 0) pthread_detach(tid);

        CFRunLoopRun();
    }
    return 0;
}
