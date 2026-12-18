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
 * 另有 TREE 命令（stdin 写 "TREE\n"）：用 IOKit **实时**遍历 USB 树，输出与
 * system_profiler SPUSBDataType 同格式的缩进文本（base64），供主进程判档位。
 * 这是「加快读硬件的速度」，不是「改成读速度」——每次都是真读，不缓存，
 * 因此 3.0 网卡经 2.0 转接头的父链变化照样能识别（user 的核心诉求）。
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
static NSLock *gOutLock = nil;                                     // stdout 写锁（事件线程 / TREE 线程）

static void LGDiag(NSString *s) {
    // 启动时 gOutLock 还没建（main 里紧接着就建），此时只有主线程写，安全。
    if (gOutLock) [gOutLock lock];
    fprintf(stdout, "##LGDIAG %s\n", [s UTF8String]);
    fflush(stdout);
    if (gOutLock) [gOutLock unlock];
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
    if (gOutLock) [gOutLock lock];
    fprintf(stdout, "##LGEVT %s\n", [b64 UTF8String]);
    fflush(stdout);
    if (gOutLock) [gOutLock unlock];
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

// ============ TREE 命令：IOKit 实时读 USB 树，输出 system_profiler 同格式文本 ============
// 速率属性两个都读（Apple 官方:
//   "USB Speed" = kUSBDevicePropertySpeed，值为 bps 数值 480000000/5000000000/...
//   "USBSpeed"  = 老栈枚举 2=480M 3=5G 4=10G 5=20G）
// 取到哪个用哪个，覆盖新旧 USB 栈。转成 "Up to 480 Mb/sec" / "Up to 5 Gb/sec" 文本，
// 与 system_profiler 输出同形，usbmac.js 的 macSpeedTextToMbps 直接能解析。
static NSString *LGSpeedText(io_object_t dev) {
    long long bps = 0;
    CFNumberRef nb = (CFNumberRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("USB Speed"), kCFAllocatorDefault, 0);
    if (nb && CFGetTypeID(nb) == CFNumberGetTypeID()) {
        CFNumberGetValue(nb, kCFNumberLongLongType, &bps);
        CFRelease(nb);
    }
    if (bps > 0) {
        if (bps >= 80000000000LL) return @"Up to 80 Gb/sec";
        if (bps >= 40000000000LL) return @"Up to 40 Gb/sec";
        if (bps >= 20000000000LL) return @"Up to 20 Gb/sec";
        if (bps >= 10000000000LL) return @"Up to 10 Gb/sec";
        if (bps >= 5000000000LL)  return @"Up to 5 Gb/sec";
        if (bps >= 480000000LL)   return @"Up to 480 Mb/sec";
        if (bps >= 120000000LL)   return @"Up to 12 Mb/sec";
        return @"Up to 1.5 Mb/sec";
    }
    long long code = 0;
    CFNumberRef nc = (CFNumberRef)IORegistryEntryCreateCFProperty(
        dev, CFSTR("USBSpeed"), kCFAllocatorDefault, 0);
    if (nc && CFGetTypeID(nc) == CFNumberGetTypeID()) {
        CFNumberGetValue(nc, kCFNumberLongLongType, &code);
        CFRelease(nc);
    }
    if (code >= 5) return @"Up to 20 Gb/sec";
    if (code == 4) return @"Up to 10 Gb/sec";
    if (code == 3) return @"Up to 5 Gb/sec";
    if (code == 2) return @"Up to 480 Mb/sec";
    return @"";
}

static NSString *LGPropString(io_object_t dev, CFStringRef key) {
    CFStringRef s = (CFStringRef)IORegistryEntryCreateCFProperty(dev, key, kCFAllocatorDefault, 0);
    if (s && CFGetTypeID(s) == CFStringGetTypeID()) {
        NSString *r = [NSString stringWithString:(__bridge NSString *)s];
        CFRelease(s);
        return r;
    }
    if (s) CFRelease(s);
    return @"";
}

static NSString *LGPropHex(io_object_t dev, CFStringRef key) {
    long long v = 0;
    CFNumberRef n = (CFNumberRef)IORegistryEntryCreateCFProperty(dev, key, kCFAllocatorDefault, 0);
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) {
        CFNumberGetValue(n, kCFNumberLongLongType, &v);
        CFRelease(n);
        return [NSString stringWithFormat:@"0x%llx", (unsigned long long)v];
    }
    if (n) CFRelease(n);
    return @"";
}

// 输出一个设备节点，depth 决定缩进（system_profiler 每级 2 空格）。
// 名称行以冒号结尾且无值；属性行 "Key: value" —— 正是 usbmac.js NAME_RE / 属性正则期待的格式。
static void LGAppendNode(NSMutableString *out, io_object_t dev, NSUInteger depth,
                         NSString *forceName, NSString *forceBus, NSString *bsdName) {
    NSString *pad = [@"" stringByPaddingToLength:depth * 2 withString:@" " startingAtIndex:0];
    NSString *name = forceName;
    if (![name length]) name = LGPropString(dev, CFSTR("USB Product Name"));
    if (![name length]) {
        io_name_t nm = {0};
        if (IORegistryEntryGetName(dev, nm) == KERN_SUCCESS) name = @(nm);
    }
    if (![name length]) name = @"USB Device";

    [out appendFormat:@"%@%@:\n", pad, name];
    NSString *sub = [pad stringByAppendingString:@"  "];

    // Bus 行：只有根总线节点需要，usbmac.js 用 busGeneration(name) 从总线节点名判 2.0/3.0。
    if ([forceBus length]) [out appendFormat:@"%@Bus: %@\n", sub, forceBus];

    NSString *vid = LGPropHex(dev, CFSTR("idVendor"));
    NSString *pid = LGPropHex(dev, CFSTR("idProduct"));
    NSString *loc = LGPropHex(dev, CFSTR("locationID"));
    NSString *spd = LGSpeedText(dev);
    NSString *typ = LGPropString(dev, CFSTR("USB Product Name"));
    if ([vid length]) [out appendFormat:@"%@Vendor ID: %@\n", sub, vid];
    if ([pid length]) [out appendFormat:@"%@Product ID: %@\n", sub, pid];
    if ([loc length]) [out appendFormat:@"%@Location ID: %@\n", sub, loc];
    if ([spd length]) [out appendFormat:@"%@Speed: %@\n", sub, spd];
    // BSD Name：macOS 网卡接口名（en5 / en7 …）。唯一标识「这块 USB 设备对应哪个网卡」，
    // 主进程用它精确匹配被测网卡，避免同型号两块网卡时张冠李戴。只有网卡才有这个属性。
    if ([bsdName length]) [out appendFormat:@"%@BSD Name: %@\n", sub, bsdName];
    // Hub 判定：usbmac.js 靠名字/type 含 \bhub\b。IOKit 里 Hub 的产品名通常就带 "Hub"。
    if ([typ length] && [[typ lowercaseString] rangeOfString:@"hub"].location != NSNotFound) {
        [out appendFormat:@"%@Type: Hub\n", sub];
    }
}

// 前置声明：LGCollectBsdNames 在下定义，但要用到后面才定义的 LGAncestors。
static NSArray *LGAncestors(io_object_t dev);

// 取某个 io_service 的 registry entry ID（十进制字符串），用作设备身份键。
static NSString *LGEntryKey(io_service_t dev) {
    uint64_t eid = 0;
    if (IORegistryEntryGetRegistryEntryID(dev, &eid) != KERN_SUCCESS) return nil;
    return [NSString stringWithFormat:@"%llu", (unsigned long long)eid];
}

// 判断一个节点是不是 USB 设备节点（IOUSBDevice / IOUSBHostDevice）。
static BOOL LGIsUsbDeviceNode(io_service_t obj) {
    io_name_t cls = {0};
    if (IORegistryEntryGetName(obj, cls) != KERN_SUCCESS) return NO;
    NSString *n = @(cls);
    return [n rangeOfString:@"USBHostDevice" options:NSCaseInsensitiveSearch].location != NSNotFound ||
           [n rangeOfString:@"USBDevice" options:NSCaseInsensitiveSearch].location != NSNotFound;
}

// 枚举所有网卡接口，取 BSD Name（enX）并回溯到对应的 USB 设备，建立
// 「USB 设备 entryID → BSD Name」映射。用于精确匹配被测网卡。
// 网卡接口（IOEthernetInterface）的父链会经过它所依附的 USB 设备，
// 因此可以从接口反查到具体是哪块 USB 设备。
static NSDictionary *LGCollectBsdNames(void) {
    NSMutableDictionary *map = [NSMutableDictionary dictionary];
    mach_port_t master = kIOMasterPortDefault;
    CFMutableDictionaryRef match = IOServiceMatching("IOEthernetInterface");
    if (!match) match = IOServiceMatching("IOEthernetController");
    if (!match) return map;
    io_iterator_t iter = IO_OBJECT_NULL;
    if (IOServiceGetMatchingServices(master, match, &iter) != KERN_SUCCESS) return map;

    io_object_t obj;
    while ((obj = IOIteratorNext(iter))) {
        @autoreleasepool {
            NSString *bsd = LGPropString(obj, CFSTR("BSD Name"));
            if ([bsd length]) {
                NSArray *anc = LGAncestors(obj);
                for (NSNumber *boxed in anc) {
                    io_service_t a = (io_service_t)[boxed unsignedLongLongValue];
                    if (!LGIsUsbDeviceNode(a)) continue;
                    NSString *k = LGEntryKey(a);
                    if (k && ![map objectForKey:k]) [map setObject:bsd forKey:k];
                    break;
                }
            }
        }
        IOObjectRelease(obj);
    }
    IOObjectRelease(iter);
    return map;
}

// 沿 kIOServicePlane 收集从根到本人的祖先链（不含本人）。
static NSArray *LGAncestors(io_object_t dev) {
    NSMutableArray *a = [NSMutableArray array];
    io_object_t cur = IO_OBJECT_NULL;
    if (IORegistryEntryGetParentEntry(dev, kIOServicePlane, &cur) != KERN_SUCCESS) return a;
    while (cur != IO_OBJECT_NULL && [a count] < 16) {
        [a insertObject:@(cur) atIndex:0];
        io_object_t next = IO_OBJECT_NULL;
        if (IORegistryEntryGetParentEntry(cur, kIOServicePlane, &next) != KERN_SUCCESS) {
            IOObjectRelease(cur);
            break;
        }
        IOObjectRelease(cur);
        cur = next;
    }
    return a;
}

// 判断某个祖先是不是 USB Hub / 控制器节点（按 class 名）；返回它该显示的名字。
static NSString *LGAncestorLabel(io_object_t obj, BOOL *isBus, NSString **busText) {
    io_name_t cls = {0};
    if (IORegistryEntryGetName(obj, cls) != KERN_SUCCESS) return nil;
    NSString *n = @(cls);
    *isBus = NO; *busText = nil;
    if ([n rangeOfString:@"OHCI" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [n rangeOfString:@"EHCI" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [n rangeOfString:@"UHCI" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        *isBus = YES; *busText = @"USB 2.0"; return @"USB 2.0 Bus";
    }
    if ([n rangeOfString:@"XHCI" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [n rangeOfString:@"USB4" options:NSCaseInsensitiveSearch].location != NSNotFound ||
        [n rangeOfString:@"Thunderbolt" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        *isBus = YES; *busText = @"USB 3.0"; return @"USB 3.0 Bus";
    }
    return nil;  // 普通 Hub 节点，交给调用方按产品名处理
}

// 生成完整 USB 树文本（system_profiler SPUSBDataType 同格式）。
// 每次调用都实时遍历 IOKit，绝不缓存 —— 这是「3.0 转 2.0 精准识别」的前提。
static NSString *LGBuildUsbTreeText(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"USB:\n"];

    mach_port_t master = kIOMasterPortDefault;
    CFMutableDictionaryRef match = IOServiceMatching("IOUSBHostDevice");
    if (!match) match = IOServiceMatching("IOUSBDevice");
    if (!match) return out;

    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(master, match, &iter);
    if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL) return out;

    // 先建「USB 设备 → BSD Name」映射（enX），供设备节点输出 BSD Name
    NSDictionary *bsdMap = LGCollectBsdNames();

    NSMutableArray *seenKeys = [NSMutableArray array];
    io_object_t obj;
    while ((obj = IOIteratorNext(iter))) {
        @autoreleasepool {
            NSArray *anc = LGAncestors(obj);
            NSString *busText = nil;
            // 先输出祖先链：根节点(总线) → 各级 Hub
            for (NSNumber *boxed in anc) {
                io_object_t a = (io_object_t)[boxed unsignedLongLongValue];
                BOOL isBus = NO; NSString *bt = nil;
                NSString *label = LGAncestorLabel(a, &isBus, &bt);
                NSString *key = [NSString stringWithFormat:@"a:%llu", (unsigned long long)a];
                if ([seenKeys containsObject:key]) continue;
                if (isBus) {
                    [seenKeys addObject:key];
                    busText = bt;
                    LGAppendNode(out, a, 1, label, bt, nil);
                } else {
                    NSString *pn = LGPropString(a, CFSTR("USB Product Name"));
                    // Hub 要输出：它的产品名 + Speed（usbmac.js 靠这个判上游 2.0 Hub 降级）
                    if ([pn length]) {
                        [seenKeys addObject:key];
                        LGAppendNode(out, a, 2, pn, nil, nil);
                    }
                }
            }
            // 再输出设备本人（深度 3，挂在最后一级 Hub / 总线之下）
            NSString *dk = [NSString stringWithFormat:@"d:%llu", (unsigned long long)obj];
            if (![seenKeys containsObject:dk]) {
                NSString *k = LGEntryKey(obj);
                NSString *bsd = (k && bsdMap) ? [bsdMap objectForKey:k] : nil;
                LGAppendNode(out, obj, 3, nil, nil, bsd);
                [seenKeys addObject:dk];
            }
        }
        IOObjectRelease(obj);
    }
    IOObjectRelease(iter);
    return out;
}

// stdout 写锁：事件线程与 TREE 命令线程可能同时写，避免行交错。
// （gOutLock 在文件顶部已声明，这里只放写行函数。）
static void LGWriteLine(NSString *prefix, NSString *payload) {
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", prefix, payload];
    [gOutLock lock];
    fputs([line UTF8String], stdout);
    fflush(stdout);
    [gOutLock unlock];
}

// stdin Reader：父进程（Electron）退出 → stdin 关闭 → 停 run loop → 进程退出。
// 同时支持 PING（心跳）与 TREE（实时读 USB 树）两条命令。
// 用 pthread 而不是 dispatch_source，少依赖一层，Xcode CLT 精简安装也能编。
static void *LGStdinWatch(void *arg) {
    (void)arg;
    char cmd[16] = {0};
    while (fgets(cmd, sizeof(cmd), stdin)) {
        if (strncmp(cmd, "PING", 4) == 0) {
            LGWriteLine(@"##LGPONG", @"");
        } else if (strncmp(cmd, "TREE", 4) == 0) {
            @autoreleasepool {
                NSString *tree = LGBuildUsbTreeText();
                NSData *d = [tree dataUsingEncoding:NSUTF8StringEncoding];
                LGWriteLine(@"##LGTREE", [d base64EncodedStringWithOptions:0]);
            }
        }
        memset(cmd, 0, sizeof(cmd));
    }
    if (gRunLoop) CFRunLoopStop(gRunLoop);
    return NULL;
}

int main(int argc, const char *argv[]) {
    (void)argc; (void)argv;
    @autoreleasepool {
        gSeen = [NSMutableDictionary dictionary];
        gOutLock = [NSLock new];   // stdout 写锁必须在任何事件/TREE 输出之前初始化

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
