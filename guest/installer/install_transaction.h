// SPDX-License-Identifier: GPL-3.0-or-later
// Included by the iOS daemon and its Foundation-only tests.
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

static BOOL realDirectory(NSString *path) {
  struct stat st;
  return lstat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode);
}
static BOOL absent(NSString *path) {
  struct stat st;
  return lstat(path.fileSystemRepresentation, &st) != 0 && errno == ENOENT;
}
static BOOL moveAside(NSString *src, NSString *dst) {
  // 只做同卷改名。失败时绝不退化为复制后删除。
  return realDirectory(src) && absent(dst) &&
         rename(src.fileSystemRepresentation, dst.fileSystemRepresentation) == 0;
}
static BOOL appName(NSString *s) {
  return [s isKindOfClass:NSString.class] && [s isEqualToString:s.lastPathComponent] &&
         [s.pathExtension isEqualToString:@"app"] && ![s hasPrefix:@"."] &&
         strlen(s.UTF8String) == [s lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
}
static BOOL regularMarker(NSString *path) {
  struct stat st;
  return lstat(path.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode);
}
// 兼容二进制和 XML。客体的 dictionaryWithContentsOfFile: 读 XML 可能返回 nil。
static NSDictionary *installDictionary(NSString *path) {
  NSData *data = regularMarker(path) ? [NSData dataWithContentsOfFile:path] : nil;
  id plist = data ? [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable
                                                              format:NULL error:nil] : nil;
  return [plist isKindOfClass:NSDictionary.class] ? plist : nil;
}
static BOOL markInstall(NSString *entry, NSString *marker) {
  return [[NSData data] writeToFile:[entry stringByAppendingPathComponent:marker] atomically:YES];
}

// Only this wrapper owns the journal. Direct drops and their hidden files stay under input/.
static BOOL claimInstall(NSString *drop, NSString *entry) {
  if (!realDirectory(drop) || mkdir(entry.fileSystemRepresentation, 0700) != 0) return NO;
  if (moveAside(drop, [entry stringByAppendingPathComponent:@"input"])) return YES;
  rmdir(entry.fileSystemRepresentation);
  return NO;
}

typedef BOOL (^RegisterBundle)(NSString *bundleID, NSString *expectedPath, BOOL required, NSDictionary *info);
typedef void (^ReportInstall)(NSString *stage, NSString *detail);

// Write the recovery record before either rename. A committed entry never rolls back.
// Rollback moves the rejected candidate back to Payload, so each step is restartable.
static BOOL restoreInstall(NSString *entry, NSDictionary *journal, NSString *dir,
                           RegisterBundle rebuild) {
  if (!absent([entry stringByAppendingPathComponent:@".committed"])) return NO;
  NSString *old = journal[@"old"], *next = journal[@"next"], *ident = journal[@"id"];
  if (![old isKindOfClass:NSString.class] || (old.length && !appName(old)) ||
      !appName(next) || ![ident isKindOfClass:NSString.class] || !ident.length ||
      ![dir.lastPathComponent isEqual:journal[@"container"]] || !realDirectory(dir)) return NO;
  NSString *backup = [entry stringByAppendingPathComponent:@".previous"];
  NSString *payload = [entry stringByAppendingPathComponent:@"input/Payload"];
  if (!realDirectory(payload)) return NO;
  NSString *src = [payload stringByAppendingPathComponent:next];
  NSString *dest = [dir stringByAppendingPathComponent:next];
  NSString *original = [dir stringByAppendingPathComponent:old];
  if (!old.length && !absent(backup)) return NO;
  if (old.length && absent(backup)) {
    // Interrupted before saving the old app, or after restoring it.
    if (!realDirectory(original)) return NO;
  } else {
    if (old.length && !realDirectory(backup)) return NO;
    if (absent(src)) {
      if (!absent(dest) && !moveAside(dest, src)) return NO;
    } else if (!realDirectory(src) || !absent(dest)) return NO;
    if (old.length && !moveAside(backup, original)) return NO;
  }
  // Data containers are never part of the transaction.
  NSDictionary *info = old.length ? installDictionary([original stringByAppendingPathComponent:@"Info.plist"]) : nil;
  return rebuild(ident, old.length ? original : nil, [journal[@"registered"] boolValue], info);
}

static NSString *replaceInstall(NSString *entry, NSString *dir, NSString *ident, NSString *next,
                                BOOL registered, NSDictionary *info, RegisterBundle rebuild,
                                ReportInstall report) {
  NSFileManager *fm = NSFileManager.defaultManager;
  NSArray *files = [fm contentsOfDirectoryAtPath:dir error:nil];
  if (!files || !realDirectory(dir) || !appName(next)) return @"Cannot inspect the bundle container.";
  NSString *old = @"";
  for (NSString *file in files) {
    if (![file.pathExtension isEqualToString:@"app"]) continue;
    if (old.length || !appName(file) || !realDirectory([dir stringByAppendingPathComponent:file]))
      return @"Unexpected contents in the bundle container.";
    old = file;
  }
  NSString *journalPath = [entry stringByAppendingPathComponent:@".install.plist"];
  NSString *backup = [entry stringByAppendingPathComponent:@".previous"];
  NSString *src = [[entry stringByAppendingPathComponent:@"input/Payload"] stringByAppendingPathComponent:next];
  NSString *dest = [dir stringByAppendingPathComponent:next];
  NSDictionary *journal = @{@"old":old, @"next":next, @"id":ident, @"container":dir.lastPathComponent,
                            @"registered":@(registered)};
  NSData *record = [NSPropertyListSerialization dataWithPropertyList:journal format:NSPropertyListBinaryFormat_v1_0
                                                            options:0 error:nil];
  if (!absent(backup) || !absent(journalPath) || ![record writeToFile:journalPath atomically:YES])
    return @"Cannot save the installation journal.";
  report(@"moving", nil);
  NSString *why = nil;
  if (old.length && !moveAside([dir stringByAppendingPathComponent:old], backup)) {
    why = @"Cannot preserve the previous app.";
  } else if (!moveAside(src, dest)) {
    why = @"Cannot move the new app into its container.";
  } else {
    report(@"registering", nil);
    if (!rebuild(ident, dest, YES, info)) why = @"LaunchServices did not register the app.";
    else if (!markInstall(entry, @".committed")) why = @"Cannot record installation completion.";
    else return nil;
  }
  report(@"restoring", why);
  if (!restoreInstall(entry, journal, dir, rebuild) || !markInstall(entry, @".rolled-back")) {
    report(@"recovery", why);
    return [why stringByAppendingString:@" Recovery will be retried on restart."];
  } else {
    report(old.length ? @"restored" : @"failed", why);
  }
  return why;
}
