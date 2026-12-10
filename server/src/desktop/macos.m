#import <AppKit/AppKit.h>
#import <UserNotifications/UserNotifications.h>
#include <stdint.h>

bool kwetsbaarheden_symbol(const char *name, uint8_t *pixels, size_t side) {
    @autoreleasepool {
        NSImage *symbol = [NSImage imageWithSystemSymbolName:[NSString stringWithUTF8String:name]
                                   accessibilityDescription:nil];
        if (symbol == nil) {
            return false;
        }
        NSBitmapImageRep *bitmap = [[NSBitmapImageRep alloc]
            initWithBitmapDataPlanes:NULL pixelsWide:side pixelsHigh:side
            bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO
            colorSpaceName:NSDeviceRGBColorSpace bitmapFormat:0
            bytesPerRow:side * 4 bitsPerPixel:32];
        NSGraphicsContext *context = [NSGraphicsContext graphicsContextWithBitmapImageRep:bitmap];
        if (context == nil) {
            return false;
        }
        [NSGraphicsContext saveGraphicsState];
        NSGraphicsContext.currentContext = context;
        double scale = (side - 4.0) / MAX(symbol.size.width, symbol.size.height);
        double width = symbol.size.width * scale;
        double height = symbol.size.height * scale;
        [symbol drawInRect:NSMakeRect((side - width) / 2.0, (side - height) / 2.0, width, height)
                  fromRect:NSZeroRect operation:NSCompositingOperationSourceOver fraction:1.0];
        [NSGraphicsContext restoreGraphicsState];
        memcpy(pixels, bitmap.bitmapData, side * side * 4);
        return true;
    }
}

void kwetsbaarheden_pick_image(void (*callback)(const char *)) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSOpenPanel *panel = [NSOpenPanel openPanel];
        panel.title = @"Screenshot kiezen";
        panel.canChooseDirectories = NO;
        panel.allowsMultipleSelection = NO;
        [panel beginWithCompletionHandler:^(NSModalResponse result) {
            callback(result == NSModalResponseOK ? panel.URL.fileSystemRepresentation : NULL);
        }];
    });
}

static NSString *const ActionNotification = @"kwetsbaarheden.user-actions";
static NSString *const OpenUserActions = @"kwetsbaarheden.open-user-actions";

bool kwetsbaarheden_replace_previous(void) {
    @autoreleasepool {
        NSString *identifier = NSBundle.mainBundle.bundleIdentifier;
        if (identifier == nil) {
            return false;
        }
        NSRunningApplication *current = NSRunningApplication.currentApplication;
        NSDate *started = current.launchDate;
        NSMutableArray<NSRunningApplication *> *previous = [NSMutableArray array];
        for (NSRunningApplication *app in
             [NSRunningApplication runningApplicationsWithBundleIdentifier:identifier]) {
            if (app.processIdentifier == current.processIdentifier || app.terminated) {
                continue;
            }
            // A later launch will perform its own handover after it acquires the startup lock.
            NSComparisonResult order = started != nil && app.launchDate != nil
                ? [app.launchDate compare:started] : NSOrderedSame;
            if (order == NSOrderedAscending ||
                (order == NSOrderedSame && app.processIdentifier < current.processIdentifier)) {
                [previous addObject:app];
                [app terminate];
            }
        }
        NSProcessInfo *process = NSProcessInfo.processInfo;
        NSTimeInterval deadline = process.systemUptime + 5.0;
        while (previous.count > 0) {
            for (NSRunningApplication *app in [previous copy]) {
                if (app.terminated) {
                    [previous removeObject:app];
                }
            }
            if (previous.count == 0) {
                break;
            }
            if (process.systemUptime >= deadline) {
                return false;
            }
            [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        return true;
    }
}

@interface KwetsbaarhedenAgent : NSObject <UNUserNotificationCenterDelegate>
@property(nonatomic) void (*callback)(uint8_t);
@property(nonatomic, strong) NSStatusItem *statusItem;
@property(nonatomic, strong) NSMenuItem *summary;
@property(nonatomic) NSUInteger actionCount;
@property(nonatomic) BOOL known;
@property(nonatomic) BOOL posting;
- (void)refreshIcon;
- (void)updateNotification:(BOOL)notify;
@end

static KwetsbaarhedenAgent *agent;

@implementation KwetsbaarhedenAgent

- (void)openWindow:(id)sender { self.callback(0); }
- (void)openActions:(id)sender { self.callback(1); }
- (void)quit:(id)sender { self.callback(3); }
- (void)didWake:(NSNotification *)notification { self.callback(4); }

- (void)reopen:(NSAppleEventDescriptor *)event reply:(NSAppleEventDescriptor *)reply {
    self.callback(0);
}

- (void)refreshIcon {
    NSUInteger count = self.actionCount;
    NSString *caption = !self.known ? @"Kwetsbaarheden · Status onbekend" :
        count == 0 ? @"Kwetsbaarheden · Geen eigen acties" :
        count == 1 ? @"Kwetsbaarheden · 1 eigen actie" :
        [NSString stringWithFormat:@"Kwetsbaarheden · %lu eigen acties", (unsigned long)count];

    NSStatusBarButton *button = self.statusItem.button;
    button.image = [NSImage imageWithSystemSymbolName:@"shield" accessibilityDescription:caption];
    button.imagePosition = NSImageLeft;
    button.title = count > 0 ? @"!" : @"";
    button.toolTip = caption;
    [button setAccessibilityLabel:caption];
    self.summary.title = caption;
}

- (void)updateNotification:(BOOL)notify {
    UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
    if (self.actionCount == 0) {
        [center removePendingNotificationRequestsWithIdentifiers:@[ActionNotification]];
        [center removeDeliveredNotificationsWithIdentifiers:@[ActionNotification]];
        return;
    }
    if (!notify || self.posting) {
        return;
    }
    self.posting = YES;
    [center requestAuthorizationWithOptions:UNAuthorizationOptionAlert
                        completionHandler:^(BOOL granted, NSError *error) {
        if (error != nil) {
            NSLog(@"Kwetsbaarheden: toestemming voor meldingen kon niet worden gecontroleerd: %@", error);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!granted || self.actionCount == 0) {
                self.posting = NO;
                return;
            }
            UNMutableNotificationContent *content = [UNMutableNotificationContent new];
            content.title = @"Actie nodig op je Mac";
            content.categoryIdentifier = ActionNotification;
            content.body = self.actionCount == 1
                ? @"Er staat een kwetsbaarheid open die je zelf kunt oplossen. Bekijk wat je kunt doen."
                : [NSString stringWithFormat:
                    @"Er staan %lu kwetsbaarheden open die je zelf kunt oplossen. Bekijk wat je kunt doen.",
                    (unsigned long)self.actionCount];
            UNNotificationRequest *request =
                [UNNotificationRequest requestWithIdentifier:ActionNotification content:content trigger:nil];
            [center addNotificationRequest:request withCompletionHandler:^(NSError *postError) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.posting = NO;
                    if (postError != nil) {
                        NSLog(@"Kwetsbaarheden: melding kon niet worden geplaatst: %@", postError);
                    }
                    if (self.actionCount == 0) {
                        [self updateNotification:NO];
                    }
                });
            }];
        });
    }];
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    completion(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionList);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
 didReceiveNotificationResponse:(UNNotificationResponse *)response
          withCompletionHandler:(void (^)(void))completion {
    if ([response.notification.request.identifier isEqualToString:ActionNotification] &&
        ([response.actionIdentifier isEqualToString:UNNotificationDefaultActionIdentifier] ||
         [response.actionIdentifier isEqualToString:OpenUserActions])) {
        self.callback(1);
    }
    completion();
}

@end

void kwetsbaarheden_start(void (*callback)(uint8_t)) {
    // Rust calls this on the main thread during boot, before AppKit finishes launching.
    @autoreleasepool {
        agent = [KwetsbaarhedenAgent new];
        agent.callback = callback;
        [NSWorkspace.sharedWorkspace.notificationCenter addObserver:agent
            selector:@selector(didWake:) name:NSWorkspaceDidWakeNotification object:nil];
        UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
        center.delegate = agent;
        UNNotificationAction *openActions = [UNNotificationAction actionWithIdentifier:OpenUserActions
            title:@"Zelf oplossen" options:UNNotificationActionOptionForeground];
        UNNotificationCategory *category = [UNNotificationCategory categoryWithIdentifier:ActionNotification
            actions:@[openActions] intentIdentifiers:@[] options:UNNotificationCategoryOptionNone];
        [center setNotificationCategories:[NSSet setWithObject:category]];
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        agent.statusItem = [NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Kwetsbaarheden"];
        agent.summary = [menu addItemWithTitle:@"" action:NULL keyEquivalent:@""];
        [menu addItem:NSMenuItem.separatorItem];
        [menu addItemWithTitle:@"Open Kwetsbaarheden" action:@selector(openWindow:) keyEquivalent:@""].target = agent;
        [menu addItemWithTitle:@"Zelf oplossen" action:@selector(openActions:) keyEquivalent:@""].target = agent;
        [menu addItem:NSMenuItem.separatorItem];
        [menu addItemWithTitle:@"Stop Kwetsbaarheden" action:@selector(quit:) keyEquivalent:@"q"].target = agent;
        agent.statusItem.menu = menu;
        [agent refreshIcon];
        [NSAppleEventManager.sharedAppleEventManager setEventHandler:agent
            andSelector:@selector(reopen:reply:) forEventClass:kCoreEventClass andEventID:kAEReopenApplication];
    });
}

void kwetsbaarheden_actions(size_t count, bool known, bool notify) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!known) {
            return;
        }
        agent.known = YES;
        agent.actionCount = count;
        [agent refreshIcon];
        [agent updateNotification:notify];
    });
}

void kwetsbaarheden_activate(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSApp unhide:nil];
        if (@available(macOS 14, *)) {
            [NSApp activate];
        } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            [NSApp activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop
        }
    });
}
