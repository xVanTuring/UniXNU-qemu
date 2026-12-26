# 进度

最近更新：2026-12-27。各项功能的细节和测量数据见 [README 的 State 一节](README.md#state)（英文）。

## 已完成

| 项目 | 现状 |
| --- | --- |
| GPU 加速 | 界面、Safari、应用都由 Mac 的 GPU 渲染 |
| 多核 | 4 个 CPU，4 线程的计算量是单线程的 3.91 倍 |
| 画面 | 2732×2048，滑动时客户机和窗口都是 57～59 帧（上限 60），每一帧都完整，不撕裂；`--screen 1440x1080` 更省性能，但没有壁纸 |
| 启动画面、锁屏、主屏幕 | 按 12.9 寸 iPad Pro 排布，苹果标志不再变形 |
| 手写笔 | 按住 Option 拖动；压力、倾斜、方位都能传到应用 |
| 触摸板 | 双指滚动、捏合、旋转、双指轻点两下；按住 Shift 滚动是双指平移；菜单 View 里可以反转滚动方向 |
| 摄像头 | 前后两个，可用图片、视频或 Mac 的摄像头；能拍照，能录像（1920×1080，30 帧/秒，带声音） |
| 视频编码 | H.264 和 HEVC，由 Mac 的硬件编码；相机、普通应用的录制和转码都能用，实测每一帧都正确 |
| 声音 | 扬声器和麦克风都能用。测试音完整播放、完整录下；播放延迟约 40 毫秒。在 Mac 扬声器上实际听过，Mac 很忙（负载 100）时也没有杂音。`--sound off` 关闭 Mac 上的播放 |
| 定位 | `scripts/qemu-location.py 纬度,经度` 设置位置，`--route 文件.gpx` 沿路线移动，`--off` 关闭；整个系统和所有应用都能收到，时区也会跟着变 |
| 时钟 | 开机时读取 Mac 的时间，不联网也正确 |
| 网络 | 有线网卡，可以走 Mac 的网络上网 |
| 安装应用 | `scripts/install-app.py` 把 Xcode 编译的应用装进正在运行的系统，几秒完成，图标立即出现在主屏幕上；连续覆盖安装 12 次、连续 3 次卸载后重装都成功 |
| 第三方应用 | 开发者公开发布的 `.ipa` 可以直接安装。实测 iSH（命令行、计算、写文件）和 PPSSPP 2.0.2（界面和设置；没有运行过游戏）。已解密的商店应用也能装：UU远程 4.52.1、网易云音乐 9.6.48、小红书 9.61 都能打开使用；最低系统版本高于 17.7 的装不了 |
| 电量 | 显示正常，默认满电并接着电源；`scripts/qemu-battery.py 15 --unplugged` 可以模拟低电量 |
| 数据盘 | 16 GB，存在 Mac 的文件里，不再占用客户机内存。加 `--data 文件` 可以保留到下次启动：重启后全部 191 个应用、主屏幕布局、拍的影片和自己安装的应用都在 |
| 稳定性 | Mac 繁忙时不再内核崩溃或磁盘掉线；窗口模式下，虚拟 CPU 的优先级高于后台编译这类任务；拖动窗口不再崩溃；记录日志后再传文件不再卡死 |

## 已知问题

- 开机后、壁纸出现之前的几秒，锁屏的时间和日期会重叠。
- `--data` 的文件只对应同一次构建的数据镜像；重新构建后要用 `--data-reset` 从头开始。Mac 自己断电或崩溃时，文件里最后写入的内容可能丢失。
- 使用 Mac 的麦克风（`--microphone mac`）还没有实际试过；目前的录音测试是用文件做的。
- 无边记曾经出现过手写笔只移动画布、画不出线的情况，之后没有再复现，原因没有确认。
- Photo Booth（依赖 OpenGL ES）和测距仪（依赖运动传感器）打开就退出。
- 没有蓝牙和运动传感器。
- 定位是模拟的（和 Xcode 的“模拟位置”相同），应用可以查出位置来自模拟。

## 做不到的部分

### 需要 Apple 认可这台设备的功能

真实的 iPad 出厂时带有 Apple 登记过的身份：序列号、芯片编号，以及写在芯片里、读不出来的密钥。Apple 的服务器用它判断对方是不是真设备。
虚拟的 iPad 没有这种身份。本项目已接入上游 [UniXNU/AppleAuthStore](https://github.com/UniXNU/AppleAuthStore)（移植到 iPadOS 17.7.11 / arm64 / 4 KiB 页）来补齐这一层：内核按白名单向 49 个系统进程注入兼容库（`zzyh`/`zzyi`），用户态跑本地 Anisette 守护进程（`unixnu-anisetted`，`127.0.0.1:6969`）与 Mescal/Absinthe 签名守护进程（`unixnu-sapd`，Unicorn 运行 Apple 的 AOSKit / Apple Music FairPlay 库，`127.0.0.1:8099`）。文件通过 `/private/var/ngpu/usrlib`、`libexec` 的 union 挂载进入只读系统目录，守护进程顶替 `misd`、`studentd` 两个未使用的 launchd 任务，CDHash 加进 owner trust cache。

| 功能 | 现在的表现 | 依据 | 替代办法 |
| --- | --- | --- | --- |
| App Store 内容 | 能打开，显示完整的 Today、榜单和 Get 按钮 | 实测，见下 | — |
| 下载、安装商店的应用 | 没有验证（预计需要登录 Apple ID，并涉及 FairPlay 解密） | 未测试 | 用 `scripts/install-app.py` 安装自己编译的应用 |
| 天气数据 | 没有重新测试 | 推断和 App Store 走同一套 Mescal 签名，接入后应可用 | 在 Safari 里看天气网站 |
| 登录 Apple ID、iCloud、信息、FaceTime、推送通知 | 设置里登录能走到输入密码（GSA `fetchAuthMode` 返回 200），实际登录没有验证；创建新 Apple Account 被 Apple 服务端拒绝（“This Mac has been used to create too many new Apple Accounts”） | 实测，见下 | 用已有的 Apple ID；iCloud 等未测 |
| 运行从 App Store 下载的应用 | 没有验证 | 应用是加密的，解密流程（`fpdec` / kernel pager）尚未接入 | 自己的项目，或有源代码的开源应用 |
| Apple Music、Apple TV 等受版权保护的内容 | 没有测试 | — | 没有保护的音乐和视频 |

App Store 实测的过程：

1. 注入兼容库后，`akd`、`accountsd`、`appstored`、`AppStore` 等进程的 Anisette 请求走到本地 `unixnu-anisetted`（`/health` 显示 `provisioned`、`store_provisioned`、`gsa_hits`/`store_hits` 增长）。
2. 兼容库补上 iPadOS 17 的 `AMSMescalFairPlay initWithMescalType:error:` hook 后，Mescal 签名请求走到 `unixnu-sapd`（`/health` 显示 `engine_loaded`、`sap_ready`、`signed`/`handshakes` 增长）。
3. 打开 App Store，走完首次欢迎页和个人化广告选择后，Today 页面正常加载内容（截图见运行记录），榜单中的 Get 按钮可见。
4. 设置里的登录和创建账号走 AuthKit 的 GSA 服务器页面。iOS 17 的 AuthKit 请求需要 Absinthe（NAC）签名头 `X-MMe-Nas-E`，补上后 `GsService2/fetchAuthMode` 从 433/434 变为 200、`/appleid/account` 从 503 变为 200；创建账号仍被 Apple 以设备创号过多拒绝。

### 没有对应硬件的功能

| 功能 | 原因 |
| --- | --- |
| Face ID、Touch ID、Apple Pay | 依赖 Apple 芯片里独立的安全处理器，它的密钥无法模拟 |
| 蜂窝网络、电话 | 没有基带，也没有 SIM 卡；上网走 Mac 的网络 |

### 不属于这一类：可以做，但还没做

运动传感器、蓝牙、OpenGL ES（Photo Booth）、让 Xcode 直接识别设备。这些不需要 Apple 认可，只是工作量和难度不同。

## 没有 iPad 时，怎样测试自己的应用

| 要测试的内容 | 在哪里测 |
| --- | --- |
| 界面、触摸、手写笔、触摸板手势、摄像头、录像、声音、定位、低电量、覆盖安装和重启后数据是否保留 | 这个虚拟机：`install-app.py` 安装 Xcode 编译的应用 |
| 准备上架的正式版本 | 这个虚拟机：直接安装上传前的 `.xcarchive`，代码和提交给 App Store 的相同，只是重新签名 |
| 需要 iPadOS 18 以上才有的功能 | Xcode 自带的 iPad 模拟器；这个虚拟机是 iPadOS 17.7 |
| 上架后的版本：下载、更新、内购 | 苹果芯片的 Mac：iPad 应用默认会出现在 Mac 的 App Store 和 TestFlight 里（开发者没有关闭的话） |
| 推送通知、iCloud 同步、登录、内购 | iPhone 上用 TestFlight；这个虚拟机里用不了 |

## 接下来

1. 实际试一次 Mac 的麦克风。
2. 把内核补丁和两处驱动修改提交给上游 UniXNU。
3. 让 Xcode 或访达直接识别这台 iPad：需要实现 Apple 的 USB 配对协议，还没有开始。
