// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#include <sys/stat.h>

@interface LSApplicationProxy : NSObject
+ (instancetype)applicationProxyForIdentifier:(NSString*)ident;
- (NSURL*)bundleURL;
- (NSString*)bundleIdentifier;
- (NSString*)bundleVersion;
@end

// 旧记录和新版可能有相同的 ID。核对注册路径及构建号，允许 /var 和 /private/var 别名。
static BOOL matchesInstallRecord(NSString* expected, NSString* build, NSString* registered, NSString* version) {
  if (!expected.length || !registered.length || (build.length && ![build isEqual:version])) return NO;
  struct stat a, b;
  return stat(expected.fileSystemRepresentation, &a) == 0 && S_ISDIR(a.st_mode) &&
         stat(registered.fileSystemRepresentation, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static inline BOOL registeredAt(NSString* ident, NSString* path, NSDictionary* info) {
  Class cls = NSClassFromString(@"LSApplicationProxy");
  if (![cls respondsToSelector:@selector(applicationProxyForIdentifier:)]) return NO;
  LSApplicationProxy* proxy = [cls applicationProxyForIdentifier:ident];
  if (![proxy respondsToSelector:@selector(bundleIdentifier)] || ![proxy.bundleIdentifier isEqual:ident] ||
      ![proxy respondsToSelector:@selector(bundleURL)] || !proxy.bundleURL.isFileURL) return NO;
  if (![info[@"CFBundleIdentifier"] isEqual:ident]) return NO;
  id build = info[@"CFBundleVersion"];
  if (build && ![build isKindOfClass:NSString.class]) return NO;
  NSString* version = [proxy respondsToSelector:@selector(bundleVersion)] ? proxy.bundleVersion : nil;
  return matchesInstallRecord(path, build, proxy.bundleURL.path, version);
}
