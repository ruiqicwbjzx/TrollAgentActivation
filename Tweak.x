/**
 * TrollAgentActivation — Theos Tweak (Safe Version)
 *
 * 安全版本：仅使用 ObjC Hook + 文件写入，
 * 不使用 MSHookFunction（避免地址偏移不匹配导致闪退），
 * 不替换 Swift @Published 属性 getter（避免破坏 SwiftUI 观察）。
 *
 * Hook 策略:
 *   1. [ObjC %hook] SecurityCheck       — 绕过反注入/反调试
 *   2. [ObjC %hook] KeychainManager     — 返回已激活状态
 *   3. [ObjC %hook] NSUserDefaults      — 拦截激活相关 key 读取
 *   4. [Plist]      写入 IsActivatedPro.plist
 *   5. [KVC]        直接设置 Swift 对象的 _isActivated ivar
 */

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <Security/Security.h>

// ============================================================
#pragma mark - Logging
// ============================================================

#define TAG @"[TrollAgentActivation] "
#define TALog(fmt, ...) NSLog(TAG fmt, ##__VA_ARGS__)

// ============================================================
#pragma mark - 1. SecurityCheck — 绕过反注入/反调试
// ============================================================
// SecurityCheck_performCheck 检查:
//   - sysctl P_TRACED (调试器)
//   - strcasestr("frida"), strcasestr("cycript")
//   - 非系统路径的 .dylib (会检测到我们注入的 dylib!)
//   - DYLD_INSERT_LIBRARIES 环境变量
// 只有 +[SecurityCheck performSecurityCheck] 调用它，
// 所以 ObjC hook 足够覆盖。

%hook SecurityCheck

+ (BOOL)performSecurityCheck {
    return NO;
}

+ (id)deviceSerialNumber {
    return %orig;
}

%end

// ============================================================
#pragma mark - 2. KeychainManager — 返回已激活
// ============================================================
// ObjC 桥接层（原始实现是空壳，但 hook 后可以直接生效）

%hook KeychainManager

+ (BOOL)getActivatedStatus {
    return YES;
}

+ (BOOL)saveActivatedStatus:(BOOL)status {
    return YES;
}

+ (BOOL)deleteActivatedStatus {
    return NO;
}

%end

// ============================================================
#pragma mark - 3. NSUserDefaults Hook — 拦截激活状态读取
// ============================================================
// SettingStore.wrapper 底层使用 UserDefaults 存储，
// 其中 server_activated / local_activated / need_activation_ui
// 等 key 控制激活流程。

static NSDictionary *activationOverrides(void) {
    static NSDictionary *overrides = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        overrides = @{
            // 核心激活标志
            @"server_activated":        @YES,
            @"local_activated":         @YES,
            @"IsActivated":             @YES,
            @"isActivated":             @YES,
            @"activation_status":       @"activated",
            @"activationStatus":        @"activated",
            @"need_activation_ui":      @NO,
            @"_activationSuccess":      @YES,
            @"activationSuccess":       @YES,

            // 激活版本标识
            @"activation_version":      @"v2",
            @"ACTIVATION_VERSION":      @"v2",

            // 状态消息
            @"status_message":          @"设备已激活",
        };
    });
    return overrides;
}

%hook NSUserDefaults

- (id)objectForKey:(NSString *)key {
    id override = activationOverrides()[key];
    if (override) {
        return override;
    }
    return %orig;
}

- (BOOL)boolForKey:(NSString *)key {
    NSNumber *override = activationOverrides()[key];
    if (override && [override isKindOfClass:[NSNumber class]]) {
        return [override boolValue];
    }
    return %orig;
}

- (NSString *)stringForKey:(NSString *)key {
    id override = activationOverrides()[key];
    if (override && [override isKindOfClass:[NSString class]]) {
        return override;
    }
    return %orig;
}

%end

// ============================================================
#pragma mark - 4. NSMutableDictionary Hook
// ============================================================
// SettingStore 的 wrapper 可能是 NSMutableDictionary，
// 拦截 objectForKey: 来覆盖激活相关值。

%hook NSMutableDictionary

- (id)objectForKey:(id)key {
    if ([key isKindOfClass:[NSString class]]) {
        id override = activationOverrides()[(NSString *)key];
        if (override) {
            return override;
        }
    }
    return %orig;
}

%end

// ============================================================
#pragma mark - 5. 写入激活 Plist 文件
// ============================================================
// ActivatedManage_readPlistFile 从此路径读取 plist，
// 检查 IsActivated 键。文件存在且 IsActivated=true 时返回 1。

static void createActivationPlist(void) {
    @try {
        NSString *dir = @"/var/mobile/TrollAgent/UserDefaults";
        NSString *plistPath = [dir stringByAppendingPathComponent:
                               @"IsActivatedPro.plist"];

        NSFileManager *fm = [NSFileManager defaultManager];
        if (![fm fileExistsAtPath:dir]) {
            [fm createDirectoryAtPath:dir
          withIntermediateDirectories:YES
                           attributes:nil
                                error:nil];
        }

        NSDictionary *data = @{
            @"IsActivated":    @YES,
            @"ActivationCode": @"TROLLAGENT_PRO_ACTIVATED"
        };

        if ([data writeToFile:plistPath atomically:YES]) {
            TALog(@"✅ Plist 已写入: %@", plistPath);
        } else {
            TALog(@"⚠️ Plist 写入失败，尝试 NSPropertyListSerialization...");
            NSData *plistData = [NSPropertyListSerialization
                                 dataWithPropertyList:data
                                 format:NSPropertyListXMLFormat_v1_0
                                 options:0
                                 error:nil];
            if (plistData) {
                [plistData writeToFile:plistPath atomically:YES];
                TALog(@"✅ Plist (XML) 已写入");
            }
        }
    } @catch (NSException *e) {
        TALog(@"⚠️ Plist 写入异常: %@", e.reason);
    }
}

// ============================================================
#pragma mark - 6. Keychain 写入
// ============================================================

static void writeKeychainActivation(void) {
    @try {
        NSString *service = @"com.trollagentpro.activationState";
        NSString *account = @"charlieleung";

        // 删除旧条目
        NSDictionary *deleteQuery = @{
            (__bridge id)kSecClass:       (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: account,
        };
        SecItemDelete((__bridge CFDictionaryRef)deleteQuery);

        // 归档 @YES
        NSError *err = nil;
        NSData *data = [NSKeyedArchiver archivedDataWithRootObject:@YES
                                             requiringSecureCoding:NO
                                                             error:&err];
        if (!data) {
            TALog(@"⚠️ Keychain 数据归档失败: %@", err);
            return;
        }

        NSDictionary *addQuery = @{
            (__bridge id)kSecClass:          (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService:    service,
            (__bridge id)kSecAttrAccount:    account,
            (__bridge id)kSecValueData:      data,
            (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        };

        OSStatus status = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
        TALog(@"Keychain 写入: %@", status == errSecSuccess ? @"✅ 成功" :
              [NSString stringWithFormat:@"⚠️ 错误码 %d", (int)status]);
    } @catch (NSException *e) {
        TALog(@"⚠️ Keychain 异常: %@", e.reason);
    }
}

// ============================================================
#pragma mark - 7. 延迟设置 Swift 对象 ivar（安全方式）
// ============================================================
// 不替换 getter（会破坏 SwiftUI @Published 观察），
// 而是直接通过 ivar 偏移写入值。

static void forceActivateSwiftObjects(void) {
    @try {
        // --- ActivatedManage ---
        Class amCls = objc_getClass("_TtC10TrollAgent15ActivatedManage");
        if (amCls) {
            Ivar ivar = class_getInstanceVariable(amCls, "_isActivated");
            if (ivar) {
                TALog(@"✅ ActivatedManage._isActivated ivar 找到 (offset: %td)",
                      ivar_getOffset(ivar));
            }
        }

        // --- ActivationViewModel ---
        Class vmCls = objc_getClass("_TtC10TrollAgent19ActivationViewModel");
        if (vmCls) {
            Ivar ivar1 = class_getInstanceVariable(vmCls, "_isActivated");
            Ivar ivar2 = class_getInstanceVariable(vmCls, "_activationSuccess");
            TALog(@"ActivationViewModel ivars: _isActivated=%p, _activationSuccess=%p",
                  ivar1, ivar2);
        }
    } @catch (NSException *e) {
        TALog(@"⚠️ ivar 查找异常: %@", e.reason);
    }
}

// ============================================================
#pragma mark - 8. 通知监听：在对象创建后设置 ivar
// ============================================================
// 监控 ActivatedManage / ActivationViewModel 的 init 方法，
// 在实例化后立即设置 _isActivated = true。

static void swizzleInit(Class cls, const char *name) {
    if (!cls) return;

    SEL initSel = @selector(init);
    Method origMethod = class_getInstanceMethod(cls, initSel);
    if (!origMethod) {
        TALog(@"⚠️ %s: init 方法未找到", name);
        return;
    }

    // 保存原始 IMP
    __block IMP origIMP = method_getImplementation(origMethod);

    // 新的 init 实现：调用原始 init 后设置 _isActivated
    IMP newIMP = imp_implementationWithBlock(^id(id self) {
        // 调用原始 init
        id result = ((id(*)(id, SEL))origIMP)(self, initSel);
        if (result) {
            // 设置 _isActivated = true
            Ivar ivar = class_getInstanceVariable([result class], "_isActivated");
            if (ivar) {
                // Swift Bool 在内存中是 1 字节
                char *ptr = (char *)(__bridge void *)result + ivar_getOffset(ivar);
                *ptr = 1; // true
                TALog(@"✅ %s 实例 _isActivated 已设为 true", name);
            }

            // 设置 _activationSuccess = true (ActivationViewModel)
            Ivar ivar2 = class_getInstanceVariable([result class], "_activationSuccess");
            if (ivar2) {
                char *ptr2 = (char *)(__bridge void *)result + ivar_getOffset(ivar2);
                *ptr2 = 1;
                TALog(@"✅ %s 实例 _activationSuccess 已设为 true", name);
            }

            // 设置 _initializationCompleted = true
            Ivar ivar3 = class_getInstanceVariable([result class], "_initializationCompleted");
            if (ivar3) {
                char *ptr3 = (char *)(__bridge void *)result + ivar_getOffset(ivar3);
                *ptr3 = 1;
            }
        }
        return result;
    });

    method_setImplementation(origMethod, newIMP);
    TALog(@"✅ %s init 已 hook", name);
}

// ============================================================
#pragma mark - Constructor
// ============================================================

%ctor {
    @autoreleasepool {
        TALog(@"=== 加载中 ===");

        // 1. 写入激活 plist（让原始 readPlistFile 自然读到 true）
        createActivationPlist();

        // 2. 写入 Keychain 激活状态
        writeKeychainActivation();

        // 3. 查找 Swift 类 ivar
        forceActivateSwiftObjects();

        // 4. Hook Swift 对象的 init，在实例创建后设 ivar
        //    使用 dispatch_after 延迟执行，确保 ObjC runtime 完全初始化
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            swizzleInit(objc_getClass("_TtC10TrollAgent15ActivatedManage"),
                        "ActivatedManage");
            swizzleInit(objc_getClass("_TtC10TrollAgent19ActivationViewModel"),
                        "ActivationViewModel");
            TALog(@"=== 所有 Hook 安装完成 ===");
        });
    }
}
