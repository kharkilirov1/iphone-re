//
//  main.m — NECP race trigger wrapper (iOS)
//
//  Wraps necp_race_trigger.c into a minimal UIKit app so it can be sideloaded via
//  AltStore. The UI shows the race counters and any flagged kernel pointers. There is
//  no graphics; the app just runs the race for N seconds on launch and prints results
//  to the on-screen text view + os_log.
//
//  See ../README_ALTSTORE.md for the sideload + build flow.
//

#import <UIKit/UIKit.h>
#import <os/log.h>

// bring in the C harness (defines reader/remover/do_action prototypes)
#import "necp_race_trigger.h"

@interface RaceViewController : UIViewController
@property (nonatomic, strong) UITextView *tv;
@end

@implementation RaceViewController

static os_log_t sLog;

// Mirrors the volatile counters in necp_race_trigger.c — redeclared here for display.
extern volatile unsigned long g_read_attempts;
extern volatile unsigned long g_read_success;
extern volatile unsigned long g_read_einval;
extern volatile unsigned long g_read_other;
extern volatile unsigned long g_anomaly;
extern volatile int g_gate_errno;
extern volatile const char *g_gate_stage;
extern volatile int g_first_other_errno;
extern volatile unsigned long g_other_errno_counts[];

- (void)loadView {
    self.tv = [[UITextView alloc] init];
    self.tv.font = [UIFont fontWithName:@"Menlo" size:10];
    self.tv.editable = NO;
    self.tv.text = @"booting...\n";
    self.view = self.tv;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.tv.textColor = UIColor.greenColor;
    sLog = os_log_create("com.research.necp", "race");

    self.tv.text = [self.tv.text stringByAppendingString:
        @"\n=== necp_race_trigger (iOS wrapper) ===\n"
         "Bug: UAF-read necp_client_get_flow_statistics (0x1b)\n"
         "     vs necp_client_remove_flow (0x12), iOS 26.5.2 23F84\n"
         "Expected: benign on PAC build; UAF visible only under KASAN/dev build.\n"
         "If a kernel pointer appears below -> LEAK; do not ship, report to Apple.\n\n"];

    // Kick the race on a background queue; UI updates on main.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self runRaceForSeconds:60];
    });

    // Refresh the on-screen counter every second.
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *t) {
            if (race_is_done()) {
                [t invalidate];
                NSString *gate;
                if (g_gate_errno) {
                    gate = [NSString stringWithFormat:
                        @"\n=== GATE CLOSED — useful diagnostic for the report ===\n"
                         "  stage : %s\n"
                         "  errno : %d  (%s)\n",
                         g_gate_stage, g_gate_errno,
                         g_gate_errno == 1 ? "EPERM — MACF gate, missing private necp entitlement" :
                         g_gate_errno == 80 ? "EAUTH — client_id HMAC validation failed" :
                         g_gate_errno == 22 ? "EINVAL — bad args / no flow registered" :
                         "other"];
                } else {
                    gate = @"";
                }
                /* errno histogram for the 'other' bucket — reveals which error
                 * GET_FLOW_STATISTICS returned in the loop. */
                NSMutableString *hist = [NSMutableString stringWithString:
                    @"\n=== 'other' errno histogram ==="];
                int firste = g_first_other_errno;
                [hist appendFormat:@"\n  first other errno : %d (%s)",
                    firste,
                    firste == 2 ? "ENOENT" :
                    firste == 3 ? "ESRCH" :
                    firste == 9 ? "EBADF" :
                    firste == 12 ? "ENOMEM" :
                    firste == 13 ? "EACCES" :
                    firste == 14 ? "EFAULT" :
                    firste == 16 ? "EBUSY" :
                    firste == 25 ? "ENOTTY" :
                    firste == 78 ? "EDOTDOT / ENOMEM (XNU)" :
                    firste == 0 ? "(unset)" : "?"];
                for (int e = 1; e < 16; e++) {
                    unsigned long c = g_other_errno_counts[e];
                    if (c) [hist appendFormat:@"\n  errno %2d : %lu", e, c];
                }
                [self append:[NSString stringWithFormat:
                    @"\n=== RACE COMPLETE ===\n"
                     "  attempts : %lu\n"
                     "  success  : %lu   (each is an anomaly for KASAN follow-up)\n"
                     "  EINVAL   : %lu   (benign race miss)\n"
                     "  other    : %lu\n"
                     "  flagged  : %lu\n%@%@",
                    g_read_attempts, g_read_success, g_read_einval, g_read_other, g_anomaly, gate, hist]];
            } else {
                NSString *gateNow = g_gate_errno ?
                    [NSString stringWithFormat:@" [GATE %d @%s]", g_gate_errno, g_gate_stage] : @"";
                NSString *otherNow = g_first_other_errno ?
                    [NSString stringWithFormat:@" other_errno=%d", g_first_other_errno] : @"";
                [self append:[NSString stringWithFormat:
                    @"attempts=%lu ok=%lu einval=%lu other=%lu flagged=%lu%@%@\n",
                    g_read_attempts, g_read_success, g_read_einval, g_read_other, g_anomaly, otherNow, gateNow]];
            }
        }];
    });
}

- (void)append:(NSString *)s {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.tv.text = [self.tv.text stringByAppendingString:s];
        NSRange bottom = {self.tv.text.length - 1, 1};
        [self.tv scrollRangeToVisible:bottom];
        os_log(sLog, "%{public}s", [s UTF8String]);
    });
}

- (void)runRaceForSeconds:(int)seconds {
    @try {
        race_run_for_seconds(seconds);   // defined in necp_race_trigger.c
    } @catch (NSException *e) {
        [self append:[NSString stringWithFormat:@"EXCEPTION: %@\n", e.reason]];
    }
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)application
   didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [[RaceViewController alloc] init];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        NSString *cls = NSStringFromClass([AppDelegate class]);
        return UIApplicationMain(argc, argv, nil, cls);
    }
}
