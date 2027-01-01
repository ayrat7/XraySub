#import <UIKit/UIKit.h>
#import <spawn.h>
#import <signal.h>
#import <fcntl.h>
#import <sys/wait.h>
#import <netdb.h>
#import <arpa/inet.h>
extern char **environ;
extern int proc_pidpath(int, void *, uint32_t);
#define UD [NSUserDefaults standardUserDefaults]
#define DIR @"/var/mobile/Documents/XraySub"

static NSString *B64(NSString *s) {
    s = [[s stringByReplacingOccurrencesOfString:@"-" withString:@"+"] stringByReplacingOccurrencesOfString:@"_" withString:@"/"];
    s = [[s componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] componentsJoinedByString:@""];
    while (s.length % 4) s = [s stringByAppendingString:@"="];
    NSData *d = [[NSData alloc] initWithBase64EncodedString:s options:0];
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
}

static NSDictionary *Stream(NSString *net, NSString *sec, NSDictionary *q) {
    NSString *host = q[@"host"] ?: @"", *path = q[@"path"] ?: @"/", *sni = q[@"sni"] ?: host;
    NSMutableDictionary *s = [@{@"network": net, @"security": sec} mutableCopy];
    if ([net isEqual:@"ws"]) s[@"wsSettings"] = @{@"path": path, @"headers": host.length ? @{@"Host": host} : @{}};
    if ([net isEqual:@"grpc"]) s[@"grpcSettings"] = @{@"serviceName": q[@"serviceName"] ?: @""};
    if ([sec isEqual:@"tls"]) s[@"tlsSettings"] = @{@"serverName": sni, @"fingerprint": q[@"fp"] ?: @"chrome"};
    if ([sec isEqual:@"reality"]) s[@"realitySettings"] = @{@"serverName": sni, @"fingerprint": q[@"fp"] ?: @"chrome",
        @"publicKey": q[@"pbk"] ?: @"", @"shortId": q[@"sid"] ?: @"", @"spiderX": q[@"spx"] ?: @""};
    return s;
}

// Ссылка -> {name, out}
static NSDictionary *Parse(NSString *link) {
    NSRange h = [link rangeOfString:@"#"];
    NSString *name = h.length ? [[link substringFromIndex:h.location + 1] stringByRemovingPercentEncoding] : nil;
    if (h.length) link = [link substringToIndex:h.location];
    NSDictionary *out = nil;
    if ([link hasPrefix:@"vmess://"]) {
        NSData *d = [B64([link substringFromIndex:8]) dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
        if (![j isKindOfClass:NSDictionary.class]) return nil;
        name = j[@"ps"];
        NSMutableDictionary *q = [j mutableCopy];
        q[@"serviceName"] = j[@"path"] ?: @"";
        out = @{@"protocol": @"vmess", @"settings": @{@"vnext": @[@{@"address": j[@"add"] ?: @"", @"port": @([j[@"port"] intValue]),
              @"users": @[@{@"id": j[@"id"] ?: @"", @"security": @"auto"}]}]},
            @"streamSettings": Stream(j[@"net"] ?: @"tcp", [j[@"tls"] isEqual:@"tls"] ? @"tls" : @"none", q)};
    } else if ([link hasPrefix:@"ss://"]) {
        NSString *b = [[link substringFromIndex:5] componentsSeparatedByString:@"?"][0];
        if (![b containsString:@"@"]) b = B64(b);
        NSRange at = [b rangeOfString:@"@" options:NSBackwardsSearch];
        if (!at.length) return nil;
        NSString *user = [b substringToIndex:at.location], *hp = [b substringFromIndex:at.location + 1];
        user = B64(user) ?: [user stringByRemovingPercentEncoding];
        NSURLComponents *u = [NSURLComponents componentsWithString:[@"ss://" stringByAppendingString:hp]];
        NSRange c = [user rangeOfString:@":"];
        if (!c.length || !u.host) return nil;
        out = @{@"protocol": @"shadowsocks", @"settings": @{@"servers": @[@{@"address": u.host, @"port": u.port ?: @443,
              @"method": [user substringToIndex:c.location], @"password": [user substringFromIndex:c.location + 1]}]}};
    } else if ([link hasPrefix:@"vless://"] || [link hasPrefix:@"trojan://"]) {
        NSURLComponents *u = [NSURLComponents componentsWithString:link];
        if (!u.host || !u.user) return nil;
        NSMutableDictionary *q = [NSMutableDictionary dictionary];
        for (NSURLQueryItem *i in u.queryItems) q[i.name] = i.value ?: @"";
        BOOL vless = [u.scheme isEqual:@"vless"];
        NSDictionary *set = vless
          ? @{@"vnext": @[@{@"address": u.host, @"port": u.port ?: @443,
                @"users": @[@{@"id": u.user, @"encryption": @"none", @"flow": q[@"flow"] ?: @""}]}]}
          : @{@"servers": @[@{@"address": u.host, @"port": u.port ?: @443, @"password": u.user}]};
        out = @{@"protocol": u.scheme, @"settings": set,
            @"streamSettings": Stream(q[@"type"] ?: @"tcp", q[@"security"] ?: (vless ? @"none" : @"tls"), q)};
    }
    return out ? @{@"name": name.length ? name : link, @"out": out} : nil;
}

static NSString *Resolve(NSString *host) {
    struct addrinfo hint = {0}, *res = NULL;
    hint.ai_family = AF_INET; hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.UTF8String, NULL, &hint, &res) || !res) return nil;
    char ip[64];
    inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, ip, sizeof ip);
    freeaddrinfo(res);
    return @(ip);
}
// возвращает nil при успехе
static NSString *Helper(NSString *cmd, NSString *ip) {
    NSString *bin = [NSBundle.mainBundle pathForResource:@"helper" ofType:nil];
    char *a[] = {(char *)bin.UTF8String, (char *)cmd.UTF8String, (char *)ip.UTF8String, NULL};
    int fd[2]; if (pipe(fd)) return @"pipe";
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
    posix_spawn_file_actions_addclose(&fa, fd[0]);
    pid_t p; int st = 0;
    int err = posix_spawn(&p, a[0], &fa, NULL, a, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(fd[1]);
    char buf[512] = {0};
    if (!err) { waitpid(p, &st, 0); fcntl(fd[0], F_SETFL, O_NONBLOCK); read(fd[0], buf, sizeof buf - 1); }
    close(fd[0]);
    if (err) return @(strerror(err));
    return st ? [NSString stringWithFormat:@"Помощник: %s (код %d)", buf, st] : nil;
}

@interface List : UITableViewController
@property NSArray *servers;
@end
@implementation List
- (void)viewDidLoad {
    [super viewDidLoad];
    [NSFileManager.defaultManager createDirectoryAtPath:DIR withIntermediateDirectories:YES attributes:nil error:nil];
    self.servers = [UD arrayForKey:@"servers"] ?: @[];
    self.title = @"XraySub";
    self.navigationItem.leftBarButtonItems = @[[self btn:@"Подписка" a:@selector(ask)], [self btn:@"⟳" a:@selector(reload)]];
    self.navigationItem.rightBarButtonItems = @[[self btn:@"Стоп" a:@selector(stop)], [self btn:@"Лог" a:@selector(log)]];
}
- (UIBarButtonItem *)btn:(NSString *)t a:(SEL)a {
    return [[UIBarButtonItem alloc] initWithTitle:t style:UIBarButtonItemStylePlain target:self action:a];
}
- (void)msg:(NSString *)m {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:nil message:m preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}
- (void)ask {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"URL подписки" message:nil preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *f) { f.text = [UD stringForKey:@"url"]; f.placeholder = @"https://…"; }];
    [a addAction:[UIAlertAction actionWithTitle:@"Загрузить" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        [UD setObject:a.textFields[0].text forKey:@"url"]; [self reload]; }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Отмена" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}
- (void)reload {
    NSURL *url = [NSURL URLWithString:[UD stringForKey:@"url"] ?: @""];
    if (!url.scheme) { [self msg:@"Сначала укажите подписку"]; return; }
    NSURLSessionConfiguration *c = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    c.connectionProxyDictionary = @{}; // напрямую, даже если прокси выключен
    c.HTTPAdditionalHeaders = @{@"User-Agent": @"v2rayNG/1.8"};
    [[[NSURLSession sessionWithConfiguration:c] dataTaskWithURL:url completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        NSString *s = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"";
        if (![s containsString:@"://"]) s = B64(s) ?: @"";
        NSMutableArray *list = [NSMutableArray array];
        for (NSString *l in [s componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
            NSDictionary *p = Parse([l stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]);
            if (p) [list addObject:p];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!list.count) { [self msg:e.localizedDescription ?: @"Серверы не найдены"]; return; }
            self.servers = list; [UD setObject:list forKey:@"servers"]; [self.tableView reloadData];
        });
    }] resume];
}
- (void)stop {
    Helper(@"stop", @"");
    pid_t p = (pid_t)[UD integerForKey:@"pid"];
    char path[4096] = {0};
    if (p > 0 && proc_pidpath(p, path, sizeof(path)) > 0 && strstr(path, "XraySub.app/xray")) { kill(p, SIGTERM); waitpid(p, NULL, 0); }
    [UD removeObjectForKey:@"pid"]; [UD removeObjectForKey:@"active"]; [self.tableView reloadData];
}
- (void)log {
    NSString *s = [NSString stringWithContentsOfFile:DIR @"/log.txt" encoding:NSUTF8StringEncoding error:nil] ?: @"Лог пуст";
    [self msg:s.length > 1500 ? [s substringFromIndex:s.length - 1500] : s];
}
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s { return self.servers.count; }
- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)i {
    UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    NSDictionary *s = self.servers[i.row];
    c.textLabel.text = s[@"name"];
    c.detailTextLabel.text = s[@"out"][@"protocol"];
    if ([s[@"name"] isEqual:[UD stringForKey:@"active"]]) c.accessoryType = UITableViewCellAccessoryCheckmark;
    return c;
}
- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)i {
    [self stop];
    NSData *raw = [NSJSONSerialization dataWithJSONObject:self.servers[i.row][@"out"] options:0 error:nil];
    NSMutableDictionary *out = [NSJSONSerialization JSONObjectWithData:raw options:NSJSONReadingMutableContainers error:nil];
    NSMutableDictionary *node = [(out[@"settings"][@"vnext"] ?: out[@"settings"][@"servers"]) firstObject];
    NSString *host = node[@"address"], *ip = Resolve(host);
    if (!ip) { [self msg:@"Не найден IPv4 сервера"]; return; }
    node[@"address"] = ip;
    for (NSString *k in @[@"tlsSettings", @"realitySettings"]) {
        NSMutableDictionary *t = out[@"streamSettings"][k];
        if (t && ![t[@"serverName"] length]) t[@"serverName"] = host;
    }
    NSDictionary *cfg = @{@"log": @{@"loglevel": @"warning"}, @"inbounds": @[
        @{@"listen": @"127.0.0.1", @"port": @10809, @"protocol": @"http"},
        @{@"listen": @"127.0.0.1", @"port": @10808, @"protocol": @"socks", @"settings": @{@"udp": @YES}}],
        @"outbounds": @[out]};
    [[NSJSONSerialization dataWithJSONObject:cfg options:0 error:nil] writeToFile:DIR @"/config.json" atomically:YES];
    NSString *bin = [NSBundle.mainBundle pathForResource:@"xray" ofType:nil];
    char *argv[] = {(char *)bin.UTF8String, "run", "-c", (char *)(DIR @"/config.json").UTF8String, NULL};
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, (DIR @"/log.txt").UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    pid_t p = 0;
    int err = posix_spawn(&p, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (err) { [self msg:[NSString stringWithFormat:@"Ошибка запуска: %s", strerror(err)]]; return; }
    [UD setInteger:p forKey:@"pid"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (waitpid(p, NULL, WNOHANG) == p) { [self log]; return; }
        NSString *fail = Helper(@"start", ip);
        if (fail) { [self stop]; [self msg:fail]; return; }
        [UD setObject:self.servers[i.row][@"name"] forKey:@"active"]; [self.tableView reloadData];
    });
}
@end

@interface App : UIResponder <UIApplicationDelegate>
@property (strong, nonatomic) UIWindow *window;
@end
@implementation App
- (BOOL)application:(UIApplication *)a didFinishLaunchingWithOptions:(NSDictionary *)o {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[List new]];
    [self.window makeKeyAndVisible];
    return YES;
}
@end
int main(int argc, char *argv[]) { @autoreleasepool { return UIApplicationMain(argc, argv, nil, @"App"); } }
