# Compatibility and current blockers

Updated 2026-12-22. Original Vita homebrew instructions execute through offline
native AOT on Windows x64. This is partial compatibility, not model certification.
One CC0 GXM sample and the original 3.74 SceShell, from the boot logo to the home
screen and LiveArea, render through their original USSE shaders.

| Corpus | Import / preparation / execution | Observed output | First remaining boundary |
| --- | --- | --- | --- |
| Unchanged VitaSDK ctrl | SELF parsed, original entry prepared and executed | 960×544 original debug-screen pixels; replayed Right displayed as Buttons:00000020 and highlighted RIGHT | Physical controller validation and broader services |
| Unchanged VitaSDK audio | Same generic loader, emitter and sole runtime | Original pixels; silence-to-square-wave via replayed Square; nonzero PCM through WinMM; maintainer answered “Ouvi o tom” | Other waveforms/configurations, NGS/codecs and timing fidelity |
| Project-owned GXM initialization probe | Original guest probe prepared and executed | Initialization/termination and original LibKernel process exit complete with status zero | No scene or shader pass |
| Project-owned module enumeration probe | Original guest instructions prepared with original LibKernel | Nonempty normal enumeration, unique UIDs and capacity truncation verified; guest exit status zero | Module info, dynamic load/unload and broader load flags |
| VitaSDK samples gxm/triangle velf (CC0 source) | Same offline AOT; its four GXP primary programs prepared offline | Clear and color triangle drawn by its original USSE programs; frame matches an independent reference; replayed Start exits with status 0 | Depth, blending, clipping, textures, other formats and generated patcher code |
| Project-owned GXM transfer homebrew | Same offline AOT and original LibKernel provider | GXM fill/copy into shared CDRAM, 960×544 display and replayed Right changing colors; all pixels checked | Contexts/scenes/USSE, async synchronization, other formats/layouts and physical input |
| Original 3.74 SceLibKernel | SELF converted; SCE relocations applied offline; initializer and exports executed in the shared runtime | Both unchanged homebrews retain pixels and replay input; audio produces nonzero PCM | Broader services, thread scheduling and firmware lifecycle |
| Original 3.74 SceShell/LiveArea | Original Paf and SceShell execute offline in the shared runtime; original 3.74 build identification printed | D9 direct entry; D10 UC2 persistent registry including regional utility IDs; D11 clock; D12 explicitly absent optional leaves 0x118/0x11b; D13 empty slots and D14 partition map; D15 registered shell/application ownership and watchdog; D16 retained merge/CSC settings; D17 mode-0 display-on request; D18 960×544 limit; GXM VSH flags 6 create one shared CDRAM parameter buffer; original PVF and FreeType execute, sa0 reads reach 2,525,048 bytes and PAF configures texture filters and addressing. Original boot-logo pixels: Paf draws the 304×120 P8 logo texture centred on black through original shaders, captured from the run's scanout | The Windows x64 PCH-1000 direct-entry run uses nine modules and the existing 392 explicit entries. Eight Paf targets (0x8211d04d, 0x8226d2dd, 0x8226d31d, 0x820ddd5b, 0x82283079, 0x82294289, 0x8229f019, 0x822312a9) now resolve automatically. With D32, Shell reaches 1,579,383 sites (8,316 entries) and Paf 780,257 (6,471 entries), bounded by their EHABI-indexed text instead of a raised limit. Relocation analysis no longer seeds 94 GXP headers as ARM code. Linear traversal still reaches 20 Paf headers (7 ARM, 14 Thumb, one in both modes) with 3,684 sites inside embedded GXP ranges. D23 shared framebuffer creation and initial query, internal GXM target allocation, D24 density and panel queries, D25 region activation and sampling state, and D26 orientation operations pass. At 6754a55, Paf passes D27 motion, D28 HID, D29 power registration, shared CDRAM allocation and an empty path open (0x80010016). The audio worker waits on an event. Before 6754a55, Shell set up vs0:vsh/shell/coldboot_plugin.rco at 0x81000d1c, its page open for 0x9910c239 returned null and Paf 0x821a1c67 faulted on that null page. With BLX LR branching through the original link register, that fault no longer occurs. Thread 135 (priority 0x52) now calls sceIoIoctl(fd, 0x1001, arg, 32, NULL, 0) on an open sa0 asset before any vs0 read. Among the nine modules only libpvf (0x8100cc92) and libSceFt2 (0x81000fd8) issue 0x1001, and both ignore the result. IoFileMgr 3.74 handles 0x1001 itself (0x810083b9, 0x81008184): it applies a masked per-file cache setting, and its result depends on mount flag 0x2000 (0x80010030), a missing cache (0x80010069) or validation (0x80010016). D31 answers both commands on sa0/vs0 with the audited 0x80010069 (exFAT flags 0x1002, no cache). Paf then inflates RCO data with SXTAH, now lowered with the other extend-and-add forms, and vs0 reads reach 887,317 bytes. SceGxm 3.74 linear textures accept every U8U8U8U8 swizzle, P4 and P8, with SetPalette. D32 dataflow traces 1,656 Shell and 583 Paf vtables and resolves AOT_MISS 0x821385d9. Paf then converts colors with NEON VCVT.U32.F32 and VQMOVN, polls an event flag, and samples the controller through Positive2 on port 0; port 1 returns 0x80340001 because the PCH-1000 lacks model capability 1. sceTouchPeekRegion returns 16 zeroed front-panel records: no host panel frames exist, so the per-process ring keeps its initial state. sceKernelCheckCallback then runs the pending ScePower registration callback with the D29 handheld payload 0x100 (battery present, no external power). _sceAppMgrGetAppMgrState returns the AppMgr 3.74 module-init block with the shared orientation and audio routing 0 for the sole shell. sceCtrlGetControllerPortInfo reports only the built-in controller, since the PCH-1000 psp2config does not load ds3.skprx. Each frame update then begins and ends on the shared framebuffer with no client handoff. Paf then lowers NEON VACGE/VACGT, VCGE.F32 and VSUB.I32, begins its first GXM scene and sets the audited libgxm 3.74 color-surface clip, YUV profiles, cull/viewport state, viewport, front/back fragment state, region clip, program usage queries and patched-program GXPs. Its fragment blend info 0x0154000f (NONE functions, full mask) is dropped exactly as the 3.74 patcher does, and F16x4 uniforms are converted with VCVTB.F16.F32 under the caller's FPSCR. Offline discovery now prepares 35 of the 113 GXP images found in the modules before execution; the other 78 keep named stop reasons. VMAD, VMAD2, VPCK and V16NMAD MUL are lowered, draws iterate COLOR and TEXCOORD inputs, run non-dependent texture queries on LINEAR P8 textures and apply the UCHAR4 blend equation, and BeginScene waits until the display queue releases its color surface. In 90-second runs Shell reaches up to 19 scenes, 55 draws and 18 displayed frames: every frame clears the target and draws the boot logo with a fading color uniform. ThreadMgr priority changes, the QAF remote-sysmodule query (retail: 0) and RTC local-to-UTC conversion follow their 3.74 code. Shell's module loop at 0x81002e3c calls _sceKernelOpenModule on libshellsvc and libcdlg with one-byte arguments. With D33 both start there, by original path, and are no longer started early. The 12 SceSysmodule IDs that follow load from the original table. `--firmware-closure` prepares 34 inventoried modules: 116 native objects, all reused on relink. np_webapi's module_start then reads the shell's own AppMgr status, built from the audited reset and declaration fields, and 24 modules reach started. With D34 the console's persistent ur0 starts empty, and the firmware itself creates ur0:app, ur0:shell, ur0:shell/tabpaper, ur0:ci and ur0:ci/file. A second start keeps them unchanged. _sceRtcGetCurrentNetworkTick reports the 3.74 unsynchronised result (1980 tick, 0x80251002). With the D34 file operations Shell creates ur0:ci/file/r.dat and writes its own 8 bytes; on the next start it reopens the file with RDWR|CREAT, keeps its contents and rewrites it. Its _sceIoMkdir("ux0:data") returns the unmounted-device 0x80010013 of the empty card slot. _sceAppMgrAppDataMount(0x69) follows AppMgr 3.74: its mkdir of ux0:music on the unmounted card returns 0x80010013 with a zeroed mount name. sceRegMgrGetKeys reads the 12 /CONFIG/ACCESSIBILITY/CC integers. Because enable_cc is still the default -1, Shell runs its closed-caption migration, and _sceIoRemove("") returns 0x80010016. sceRegMgrSetKeys then commits enable_cc = 0 to the console store. libshellsvc's client then opens the published SceShellSvcServerMP pipe, which the server side created earlier, by name, receiving a new handle of the same object. It then reads the pipe creator's process id and opens the SceShellSvcServerMC semaphore. It sends the 0x40-byte connect request into the pipe's byte ring and signals the server semaphores. It then waits on the reply semaphore with a 500 ms timeout. The server thread opens a published event flag and registers a termination callback for the client process. It then reads the shell's status by application id. Next, a SceShell database library opens the published mutex SceDbsl_AVContent.db (0x8002450a), then creates it with attributes 0x2080 and an 8-byte option block. Another thread then makes a timed event flag wait. Shell then asks AppMgr for the user directory, which creates ur0:user/00 on first boot. It getstats ur0:user/00/psnfriend/database/friends.db (absent) and removes its SQLite journal. With D35 the database directory reports its one-cluster DataLength, and the firmware writes friends.db.tmp (16 KiB) itself. It renames it to friends.db through the audited _sceIoRename, and _sceIoSync("ur0:") returns 0 as in 3.74. SceSqliteVsh then calls the methods of its sqlite3_vfs, whose six scalar header words hid the method run from D32 pointer discovery. All 160 relocated data pointers of that module that land on EHABI Thumb function starts are now explicit offline entries (D7), 553 in total. _sceAppMgrGetRawPath then normalises friends.db through FIOS to ur0:/user/00/psnfriend/database/friends.db, and SQLite opens it with its survive-suspend flag 0x10000, sets its buffer cache unit with sceIoIoctl 0x1001, reads the database header with _sceIoPread, locks it with sceIoFlockForSystem and finishes with friends.db. The firmware then creates and fills ur0:contacts/database/addressbook.db, user/00/psnmsg/messages.db and user/00/grpmsg/database/grpmsgui.db through SQLite, syncing each parent directory, and calls sceNetInit. Its SceNetPs global control 0x14 returns four random bytes. With the D36 internal stack it opens fd 128 (AF_INET, type 6), registers the loopback key 127.0.0.1:3658 with ioctl 0x802450c9, closes the socket and succeeds. Shell then sets global control 0x20000020. Its SceNetConfigUpInterface brings up lo0, the only interface SceNetPs attaches at module start, from flags 0x8008 to 0x8009 through SIOCGIFFLAGS and SIOCSIFFLAGS on a UDP socket. It then:
- clears lo0's inet address with SIOCDIFADDR, which returns 49 as there is none;
- adds 127.0.0.1/8 with SIOCAIFADDR, which installs the host route;
- installs 127.0.0.0/8 through a PF_ROUTE socket, whose RTM_ADD reply returns to the sender;
- reads the interface list (lo0 only).

No host network is touched. The console's D37 vd0 is a FAT16 volume that starts empty, and SceShell manages vd0:network/ifstat.bin itself. D38 typed the D10 store: the UC2 string defaults were added and the existing integer store migrated with every value kept. The Shell reads /CONFIG/NET/primary_dns_for_3g and goes on. SceLibNetCtl then runs GcAuthMgr AdhocBB224Init, which keeps its kernel-private random context. It creates the FIFO message pipe SceNetAdhocAuthMbx (attributes 0x10c, within ThreadMgr's user mask 0x98f). The Shell reads /CONFIG/NP/env with a 17-byte buffer; past the stored "np" value it receives the RegMgr pool's earlier contents, as the firmware returns them. vd0 is still empty at that point. Through Paf's module helper the Shell then loads and starts the original vs0:vsh/shell/livespace_db.suprx (SceLsdb) by path, about 6 guest seconds and 45 million instructions in. SceLsdb reads region 2 (UC2) through sceRegMgrSrvGetRegion. A thread then waits on a mutex another thread holds, which is now an audited ThreadMgr wait. About 7 guest seconds in, original SqliteVsh opens a temporary file and calls sceAppMgrWorkDirMount(0xc8). D39 mounts ur0:temp/sqlite as a PFS redirect drive behind a td<hex>: overlay. SqliteVsh then creates its own temporary files there and deletes them while open (SCEDEL~ rename). The Shell also turns its overlay plane off and watches the D38 string key /CONFIG/NP/country. About 9.6 guest seconds in, with 49 frames displayed, the Shell calls SceSblQafMgrIsAllowNpTest. D40 declares the PCH-1000 profile's tm0:utoken/utoken.dat absent, so the original token read fails and NP test stays off. vd0 is still empty and ifstat.bin has not been created. A separate isolated check of the 49-instruction PAF matrix routine at 0x8205a819 matched all 16 outputs on 128 inputs. Shared synchronization and sole-overlay RGB scanout have synthetic coverage only | D41: the system software version is the console's converted firmware PUP version (0x03740000 for the 3.74 PUP), recorded with its SHA-256; np_common reads it as "3.74". The Shell then lists the empty ur0:shell/whats_new through the audited exFAT directory services. It allocates SceScreenShotBuffer (0x0c208060, 0x1fe000 bytes, PHYCONT option) as a private block, aligned to 1 MiB as Sysmem does, and reads the unset debug network tick (0x80251002, the 1980 tick). Run on 2026-12-17 on a copy of the PCH-1000 profile, at 23.9 million instructions: SceAppMgrShellWatchDog expired at 34.9 guest seconds. Guest time follows the host clock (D11), and software GXM took 11.6 s of it for 165 draws. The main thread was still waiting on vblank and polling the controller (459 and 670 calls), but the Shell had not yet reached the loop that calls sceAppMgrReceiveShellEventNum, the audited watchdog refresh. GXM displayed the boot logo in 61 scenes. The guest clock policy remains open (see testing.md).

On 2026-12-19 the same Windows x64 PCH-1000 direct entry on a fresh profile copy reached the retained RTC network tick even before optimization. The watchdog and D11 clock were unchanged. With the unsynchronized retained tick handled and lightweight condition names copied within the 3.74 limit, the runtime linked against 116 verified guest objects reached _sceKernelLoadStartModule (NID 0x60647592, PC 0x8200677c) for vs0:vsh/common/libmtp.suprx. LibKernel 3.74 at 0x8100a728 packs the load flags, option and optional status. ModuleMgr at 0x81008344 loads the prepared path and starts the module. With that call implemented, libmtp started and requested a 0x60000-byte block with attributes 0x200004. After handling explicit alignment, libmtp creates a thread with an eight-byte default option and a lightweight condition waiter uses a positive timeout. A signal freezes the remaining time. A timeout returns 0x80028005 after reacquiring the mutex. Zero-duration waits and nondefault thread options still stop. Two profile copies reached sceRegMgrUtilityGetBin (NID 0xefcfa182, PC 0x827d6490) after 78 and 77 displayed frames with the watchdog armed. RegMgr 3.74 table entry 8 maps ID 0x450f32 to /CONFIG/NP/account_id. The preparation step now binds enabled binary IDs to resolved paths, without embedding their values. UtilityGetBin (0x8100dfa4) uses the same 0x810076cc core and copy pool as GetKeyBin. Two isolated runs reached sceRegMgrUtilityGetStr (NID 0x1fe8949e, PC 0x827d6480) after 67 and 75 displayed frames. ID 0x598438 selects /CONFIG/SYSTEM/username. The service now resolves the ID. An existing v4 profile still stops at the absent value and its registry remains byte-identical. On a fresh PCH-1000 UC2 profile with empty ur0 and vd0 the D38 generator persisted the name on first boot and reused the exact stored bytes after restart. RegMgr 3.74 batch reads now handle binary records, cached bytes and overlapping output buffers. The previous v5 profile still lacks the ranged records and retains both its store and attributes byte for byte. A fresh UC2 profile with 160 firmware-derived instances passed sceRegMgrGetKeys (0x827d5c80) and reached sceMtpIfGetPort (NID 0x352f61b9, PC 0x827d5ad0) on creation and restart, after 68 and 63 displayed frames respectively. Each run took about 12.5 seconds to that stop, with an identical black final frame. A synthetic four-key read fell from 2.91 to 2.50 microseconds median per call. Rechecking the original registry manifest and deriving the extra records took 26.15 ms median, up from 24.26 ms. Neither measurement establishes a frame-rate gain. MtpIf 3.74 (0x81000c40, 0x81000604) now returns a single opaque USB descriptor per console for system callers and index 1. Original libmtp passes that identity to sceMtpIfStartPort (NID 0x1624280e, PC 0x827d5aa0). StartPort and StopPort now check permissions, claim or release by the original ordering, and reject invalid descriptors. The driver needs D12 leaf 0x112 to prepare its USB string descriptor. An undeclared leaf stopped both boots of the original three-absence test setup. Only the new isolated UC2 test profile declared that leaf absent. It took the firmware's missing-leaf path and stopped at the next prerequisite inside the same call, before USB activation. First boot and restart displayed 66 and 74 frames in 13.54 and 11.28 seconds, with identical black final frames and byte-identical registry contents after restart. Median synthetic GetPort dispatch was 1.99 microseconds before and 1.98 after. This does not measure frame rate.

The follow-up on this same isolated profile passed the MTP start, connection check and device-state read. UsbMtp 3.74 prepares two packet layouts in the 0x11000-byte allocation before setting event bit 2 (0x810005fa..0x81000692). The driver can start independently of an external connection. UDCD on bus 2 publishes 0x2111 at 0x81006b04..0x81006b1a. In the [VitaSDK status definitions](https://docs.vitasdk.org/group__SceUdcdKernel.html) this includes a disconnected cable and a new connection state. This HLE covers the disconnected controller only. It performs no host USB access, enumeration, or transfers. The 24-byte system query preserves the last word because the original wrapper defines only the first five.

The original libmtp then waited on a timer at PC 0x8200632c. The runtime now handles the untimed 0x8000 event, including pulse and auto-clear. ScePaf next exercised Thumb VNEG.S32 at 0x820ef065 and VCGT.S32 at 0x820ef08d. The offline ARM/Thumb emitter supports wrapping integer VNEG and signed 32-bit VCGT between lanes and VCLT against zero. Re-emitting 79 guest translation units with the same offline entry evidence changed four sources. The next GXM call at 0x822b1e18 requested F16_R000 and then a four-channel F16 descriptor. The non-extended linear formats follow the 3.74 table at 0x8102200c, with four- or eight-byte data alignment. This tests descriptor initialization only. The same test profile reached VCVT.F16.F32 in ScePaf at 0x820ef997.

The ARM and Thumb emitters now convert four float lanes to IEEE half precision with SIMD rounding, signed zero, input denormal flushing, default NaNs and overlapping registers (ARMv7-A A8.8.311). The 3.74 run next reached sceGxmColorSurfaceInit at 0x822b2138. The linear A8B8G8R8 descriptor now encodes MSAA downscale and 32/64-bit output independently (libgxm 0x81018b30, format table 0x81021acc). The renderer still stops on an unsupported scene layout. The latest isolated 3.74 boot (35 original modules, test-only offline identity, leaf 0x112 declared absent) reached font processing after network, audio and power initialization. Offline discovery follows sparse [legacy driver callback records](https://github.com/freetype/freetype/blob/VER-2-4-12/include/freetype/internal/ftdriver.h) only with matching relocations, shared size stubs and indexed Thumb function starts. The [glyph and renderer classes](https://github.com/freetype/freetype/blob/master/include/freetype/ftrender.h) and [raster table](https://github.com/freetype/freetype/blob/master/include/freetype/ftimage.h) use the same function checks. This added 47 entries to SceLibft2 and changed no other module’s entry set. The native ARM/Thumb emitter deinterleaves four-register VLD2.16/32 loads and computes signed 32-bit min/max and pairwise reductions. The first glyph bounds loop ran all seven vector iterations. VMVN.I32 now expands the filled immediate in the second loop. The boot passed glyph initialization, rendering and named AppMgr status lookup. With no pre-install mount, the original getstat for `pd0:data/systembgm/home.at9` stops at the undeclared pidata partition (D14). With `--pd0` and five installed music files, SceShell registered its panel listener and set priority 14 on the open descriptor. A descriptor trace confirmed a 16,384-byte read at offset zero from `pd0:data/systembgm/home.at9`. Playback remains unverified. With per-application event counts and untimed thread joins, a 3.74 boot reached `vs0:data/internal/keylock/keylock.png` after 161 presentations and 442 draws. IoFileMgr 3.74 vfsOpen and exFAT resolve 0x10001 as read-only with a separate suspend policy. SceShell read through the last byte of the 129,339-byte PNG. Its user SystemParamGetStr goes through the same ID lookup and copy-out as UtilityGetStr. GetKeysInfo now returns the validated key types and sizes in one copy-out. On retail Wi-Fi PCH-1000, SceBt reads the boot configuration from bt_enable, flight_mode and bt_config. Radio traffic and later reconfiguration remain unsupported. Ad network time reached the normal unsynchronised RTC result with both network clocks unset. On a fresh 3.74 profile, SceShell then requested _sceAppMgrLaunchAppByPath4 at 0x823a12d8, passing `vs0:vsh/initialsetup/initialsetup.self` and `NPXS10062` after 161 presentations and 442 draws. Offline discovery verified 28 providers plus the initial setup image (9,964 entries across 29 modules). Its dependencies include zero-length RW LOADs at zero both with and without a page reservation. Repeating SceShell discovery left all 148 checked preparation files byte-identical. Supplying the same `--firmware-inventory` and `--firmware-process vs0:vsh/initialsetup/initialsetup.self` to `prepare` and `run` links the second CPU image offline and checks its original path, SELF, ELF and dependency identities. Without the option the standalone package stays separate. A Windows x64 preparation took 229.75 s with 118 shell objects already available. Repeating it reused all 171 objects in 97.87 s (about 56 s rediscovering reachable code by file timestamps). The separate run identity and executable check took 21.10 s before profile access. The 3.74 shell now triggers the actual Path4 request with r2, optional string, flags and parameter pointer all zero. After the native batch the scheduler stages 29 modules and restores the 35 shell modules at the same 0x81000000 base. AppMgr reserves ID 4 in state 0x301. Its no-option path selects the full-game budget (3.74, 0x81001f10). ProcessMgr creates a dormant main thread at 0x81001b64. InitialSetup now owns a private 0x40000-byte stack and TLS. Its priority 0x100000f3 resolves to 147. The companion loader now binds the exact PARAM.SFO bytes to the firmware inventory. AppMgr 0x8101f39c mounts the original directory as app0: using PfsMgr redirect mode 0x14 on immutable vs0. On a new isolated 3.74 test profile the original NPXS10062 request reached four private mounts. AppMgr used ur0 savedata for the registry account and read-only sys/data external paths on vs0. The clean save mount added three ur0 directories with no save files. AppMgr promotes the reserved ID to 0x1004 at 0x8100c196. The slot adopts the new PID and transitions from 0x301 to 0x31. With Shell registered, 0x8100ebd4 skips direct process start. Path4 returns the PID, queues Shell event 2 (PID, app ID) and leaves event 0x20000004 pending for the child. A 3.74 boot consumed the event and made three status queries for 0x1004. Until activation the new running-list entry has +0x28 clear and does not own audio. ScePower mask 1 refreshes auto-suspend independently of display activity. The original AVConfig request sets all three handheld idle intervals to 600 seconds. Expiry still stops at the callback boundary. A silent 3.74 boot reached the original sceAppMgrActivateApp(0x1004) call at 0x81458188. First activation selected the new PID on both heads with the Shell overlay. AppMgr 0x81006e5c sets the running entry's BGM priority to -1, so 0x810062bc still skips it. The child now advances the ordered preload list with separate 16 KiB stacks and TLS. LibKernel and DriverUser exited with status zero, including the motion readiness retry loop and process-local lightweight mutex lifecycle. AvcodecUser has no entry. ShellSvc opened the published semaphore, mapped the shared block read/write (0x30), obtained its base and queried the child budget and PID. It created a private mutex and passed the indirect LibKernel call at 0x820370b6. Offline discovery recovered its Thumb target from a reached read-only table with null leading slots, relocated pointers and matching EHABI starts. AppMgr 0x8100e8be signals its worker. With no Path4 flags the Shell resumes immediately and reads ATTRIBUTE and ATTRIBUTE2 from the verified application metadata. The child now has local handles to published pipes, semaphores and event flags. The Shell audio-state query passed with no chat owner. ShellSvc sent a vector, signaled a semaphore and returned zero after the reply. CommonDialog used the full-game dialog partition for its worker, read the title, button assignment and language, and completed after 9,656 instructions. All preload entries finished. ProcessMgr released InitialSetup main at 0x810007c1 and AppMgr entered state 0x12. Shell consumed the startup event and queried the running list. AppMgr 3.74 0x81011a50 includes the started child, independently of foreground ownership. InitialSetup requested ScePaf through system module ID 0x80000008 with 24 argument bytes. Its own module_start initialized the console streams, allocated 32 MiB of private user memory and returned to the caller. ShellSvc then created its private condition and a 4 KiB worker. InitialSetup loaded and started the original web map plug-in (299 module_start instructions), loaded public system group 4 and entered NetCtl after opening a type-6 socket on the internal stack. After a nonblocking message-pipe send, an indirect call needed a callback beyond the first row of a statically addressed array. The scanner recovered 14 Thumb callbacks in this array without extra entries. Shell then dispatched request 0xa0002 through a sorted range table with 22 rows. Its 64 relocated slots identify 61 distinct Thumb function starts. A 3.74 boot passed the CommonGuiDialog load by internal ID without arguments and initialized a PAF client with a private 2 MiB GXM parameter buffer, one display queue slot and a 40-byte callback payload. The child resolved the external font path via its own drive and ran FreeType's hinter, computed Thumb divide and PostScript parser. A PAF worker read the system fonts and changed its relative priority. The child created its GXM context and shader patcher, queried GXP parameters and initialized display surfaces. The assistant selected its own controller mode, requested panel orientation and registered keyboard callbacks. It opened a separate stereo port at 48 kHz. The map plug-in published a 9 MiB uncached block and a simple event. The assistant consumed its launch notification, read the registry and completed a ScreenShot IPC exchange. Shell resolved caller and foreground PIDs. The assistant issued two draws and ran Paf clipping with VCGE.F32 against zero. Offline lowering now covers SA update programs with literals, VDP, VCOMP RCP/RSQ, VBW, VMAD3, F16 operations on internal registers, SMP with F16 coordinates and shared data-ready counters, and per-instance vertex programs; 72 of the 125 GXP images prepare. Draws keep half TEXCOORD vertex outputs (varyings +0x18, loaded by SceGxm 0x8100a4f8) at F16 precision, sample U8 and every explicit U8U8U8U8 swizzle, and evaluate RCP(RSQ(+0)) as +0 for compiled square roots. F16 iterator lanes the vertex program does not write carry an F16 NaN that stops when converted. Iterator attribute bit 25 is read as perspective correction from the DOUTI-like word layout; this is structural, not hardware-verified. With these, the assistant reaches 23 draws before a Paf vertex program that needs VDUAL and uniforms read from memory (buffer flags 0x30000000). Lowering now also covers uniform-buffer loads (one resident buffer 14 entry, which all 10 such firmware programs use), VTST with forward predicated branches, VDUAL with the inferred vec4 W flag, constant ROM entry 12 and VCOMP LOG/EXP with source modifiers; 77 of the 125 GXP images prepare. The assistant then reached 55 draws and queued its first display frame before initializing an F16F16F16F16 linear color surface (0x01200000). libgxm 3.74's format table requires the 64-bit output size; scenes on it store the fragment program's F16x4 output unchanged, and the background texture samples F16F16F16F16. Blending into F16 surfaces still stops. Lowering then added VMAD/FMAD, FEXP/FLOG and F16 operands in VDUAL, the decoded VDUAL swizzle tables, V32/V16FRC and DP, generic and conditional F32 VMOV, F16 VCOMP results, internal VPCK sources and dependent-sampler state at its table offsets. F16 lanes computed from undefined registers, and the vec4 VDUAL internal W lane, stay undefined until they are read. Each inferred rule is marked in usse.py. With these, 96 of the 125 GXP images prepare. Draws sample one-component F16 textures. Packed F32 vec3 uniforms keep libgxm's padding word. An undefined fragment alpha without blending keeps the surface alpha. Scene dependency flags are accepted, and CW/CCW culling (winding judged on the surface, inferred from Vita3K) is applied. pow(+0,y) follows the compiler's EXP(y*LOG(x)) lowering through LOG(0)=-infinity. Contexts start with libgxm 3.74's default state (depth LESS_EQUAL with writes, stencil ALWAYS/KEEP; 0x8100ecf4). Each scene tests and writes one F32 depth per pixel, starting from the surface's background depth. Force load or store, stencil, two-sided state and multisampled depth still stop. Vertices beyond the x/y clip planes rasterise in screen space, and triangles crossing z = -w or z = w are clipped in clip space (both inferred, not hardware-verified). With these and child semaphore polling, a 3.74 boot ran 180 s without a stop. InitialSetup issued 12,201 draws in 1,358 scenes and queued 200 frames, at about 2.7 frames per second (draws took 115 of 181 s). Each frame composes the original first-boot screen (the glossy panel with its protective film peeling at the top right corner). Paf then covers it with an opaque black full-screen quad (fragment GUID a69c7deb, no blend), which never switched to a blended fade during the run. The starved thread was InitialSetup's ScePafJobDefault (priority 160): one scheduled core always ran the main thread (147), which renders without waiting for the GPU. Guest threads now share three virtual user cores (D42). Each process now has its own eight MAIN ports, one BGM port and one VOICE port with SceAudio 3.74's IDs and argument checks. Children can also ask whether the Shell crashed. Lightweight mutex options up to four bytes are accepted, and `sceSysmoduleIsLoaded` answers for prepared public IDs. With these, the job thread created its FileIOLock and checked system module 0x2d. Paf's cover then began to fade: the last frame of a 60 s run shows the first-boot panel, still dim. That run stopped when an InitialSetup worker (priority 164) called `_sceAppMgrGameDataMount` for `pd0:/app/NPXS10007`. AppMgr 3.74 (0x8101b4c0) reads that title's plain `sce_sys/param.sfo`, finds `sce_pfs` (0x81019d90) and then needs the title's NpDrm license and an encrypted PFS mount. Its other installed files, including `icon0.png` and the SELFs, are PFS ciphertext, so the mount stays stopped: the runtime has no keys or decrypter. D43 now records that boundary. The mount implements the branch for a title absent from pd0: the kernel getstat of its `param.sfo` fails and AppMgr returns 0x8080000d with a zeroed name. An installed title still stops. With the original pd0 a 3.74 run reached that stop again after 63 s. With a pd0 holding only `data/`, two runs stopped earlier on the 30-second Shell watchdog (after 34 and 48 s), before InitialSetup started. The cause is not yet known; the watchdog counts host time. One run stopped on the 30-second Shell watchdog and one on a Paf heap-integrity abort at 0x8209f92c in Shell thread 108; neither repeated. The scanner recovered 252 Paf adjustment thunks across twelve embedded-object vtables in each process. The FreeType image has 468 AOT entries and 70,757 reachable instruction sites, including the computed shift destinations. ThreadMgr 0x8102c4ec checks caller-local thread handles before accepting start arguments. ScePaf opened an audio port and set its volume without submitting PCM. The registry remained byte-identical.

On 2026-12-22 the same direct entry reached the original home screen and LiveArea. In one session from an empty profile, the original InitialSetup runs by touch from its first page to its last, writes the registry itself and exits, and the Shell shows both home pages and their icons. A later start begins at the lock screen. Touch peels the lock screen, changes the page, opens the Settings LiveArea, returns to the home screen, closes the LiveArea by its corner and closes the original hint dialogs. A panel frame takes 65 to 150 ms, most of it software GXM. Remaining limits on this path:
- These runs used the one test profile whose IdStorage leaf 0x112 the maintainer declared absent (D12). The same package prepared and started by `psvn.py`, on the two profiles that later received the declaration, reaches the lock screen and the InitialSetup pages. A profile without it stops at the UsbMtp lookup of 0x112.
- Start on the Settings LiveArea opens the original Settings application. Its list scrolls. Security, Location Data, Date & Time, Language, Accessibility and Power Save Settings open and return with the on-screen Back button. The touch walks used a diagnostic build of the same runtime with scripted touch.
- On 2026-12-27 Flight Mode, Network, Devices, Sound & Display and Theme & Background opened too, as did the quick menu (PS button held) and the LiveArea refresh, which ends in the original NW-2026-0 message. Notifications stops by name at the undeclared IdStorage leaf 0x11c (D12). System opens with its System Information, Auto-Start Settings and Error History pages, and so does Format; none of the Format actions was tried.
- On 2026-12-28 four more system applications opened and drew their own pages: Parental Controls up to its passcode keypad, Trophies with its menu, the manual of an installed game with its pages, and Content Manager. Content Manager lists and selects the installed game with its real size, but nothing was deleted. Copy Content reaches the request to connect a PC by USB, and no transfer was tried.
- Start on any other system application stops by name, because its image is not prepared. The LiveArea help button stops the same way at the Browser (NPXS10003).
- Holding an icon opens home screen editing, which shows its remove buttons and the new page and returns to normal. Icons were not moved or removed. The LiveArea of an installed game opens and closes by touch.
- The PS button suspends Settings and returns to its LiveArea. Continue resumes it on the same page, also after a suspension while it was loading. Peeling the page closes the suspended application, and Start opens it again. The same cycle works with Content Manager, Trophies and Parental Controls, also one after the other in one session. It also works with LEGO The Hobbit, which resumed at its title screen. These were scripted headless Windows x64 sessions. While the host is overloaded and the Shell draws only a few frames per second, a short touch can be lost.
- Without input, the panel turns off and the console sleeps (D29). A click or the PS button brings the lock screen back. This was checked in a headless Windows x64 session.
- `_vshSblSsDecryptWithPortability` returns 0x800f0016 for the console's secure keys, which the runtime does not hold. The receipt counts these refusals.
- The pd0 used holds only `data/`, without Welcome Park (D43). The memory card slot is empty and there is no network.
- On 2026-12-24 a console made by the setup command (D51), without pd0 and with LEGO The Hobbit on its card, ran the original InitialSetup by touch from the launcher. The Shell then built its database, listed the game and started it up to its save slot menu, in one session.

For a uniform-only USSE draw, reusing the packed fragment color within a draw reduced the median from 20.949 to 4.298 ms and p95 from 26.138 to 4.647 ms. Each version ran six alternating batches of ten measured draws after warmup (Clang 22.1.8 Release /fp:strict, two triangles, 960 x 544, stride 968). The test checked pixels, coverage and padding on every draw.

The same software renderer now also reuses color when all consumed iterators are bit-identical finite F32 values at every vertex, with positive finite reciprocal W, nearest rounding and no texture queries. Blending remains per destination. A constant COLOR0 quad on the same 960 x 544 fixture measured 36.589 to 4.404 ms median and 54.844 to 6.103 ms p95 against 4e6b716 (12 alternating batches of ten draws per version, two warmups per batch). In an isolated 3.74 UC2 boot, recomputing the original fragment shader at every affected sample matched all 31,856,640 packed colors across 61 full-screen draws. The uninstrumented build displayed 114 frames before the same MTP/UDCD stop in 9.53 seconds. Its final frame showed the Sony Interactive Entertainment logo. The number and timing of submitted draws vary across boots. These measurements do not establish a LiveArea frame rate or a new boot milestone.

Unblended constant-color triangles now fill exact scanline spans. Against b3d8825 on the same 960 x 544, stride 968 fixture, uniform median/p95 fell from 4.284/4.631 to 0.064/0.097 ms and constant COLOR0 from 4.286/4.563 to 0.065/0.078 ms. Seven alternating batches of 24 draws per case and build followed two warmups per batch, with coverage, pixels and padding checked every draw. The scalar coverage test also compares 128 deterministic strips. On 3.74, RGB summaries matched from draw to submission to latch for all 136 and 154 panel submissions in the before/after diagnostic boots. Both showed two visible sequences separated by 32 black submissions. Both ended with black already in the guest framebuffer at the same pre-install partition query.
| LEGO The Hobbit PCSB00503 | PKG and its public PARAM.SFO agree on content ID EP1018-PCSB00503_00-LEGOHOBBIT000000 | Version 01.00, category gd, system version word 0x03010000 | Installed from the PKG and its license file (D44): 297 files, every PFS page and sector HMAC verified. `eboot.bin` and its `libc`, `libfios2` and `libult` prepare with the firmware closure. Prepared together with the original Shell (D46), it starts from its LiveArea on the virtual card (D45). Its logos, title and menu are drawn by the original shaders and take scripted buttons, it saves, starts again with that save on the card, and it enters the first level, The Mines of Erebor. The game's ATRAC9 music is decoded (D47): the sound recorded in the title screen matches `quest4erebor_title.at9` at the same time and speed. The introduction video of that level plays to its end with subtitles (D48): its pictures were checked by eye, and its recorded sound equals the decoded track sample for sample after a half-second fade, with one 21 ms gap in 21 seconds. The runs use the ordinary runtime, with the sound output replaced by a file and a longer session limit; playback on host speakers was not checked in this game. In the level a 15-minute run had about 200 seconds of play without a stop or a skipped draw: the hero runs to a touched spot, attacks and the camera follows. The level's shadow map pass is drawn. With the GPU renderer (D49) on an 8-core host with a discrete GPU, 170 seconds of scripted play held 30 frames per second in every ten-second interval, about 22 ms of work per 33 ms frame; no draw was declined. The software renderer had shown about 5. Other GPUs, Linux and macOS were not run, and the rest of the game was not reached |
| God of War Collection PCSF00438 | PKG and its public PARAM.SFO agree on content ID EP9000-PCSF00438_00-GOWCEU060100SHIP | Version 01.00, category gd, system version word 0x03010000 | Installed from the PKG and its license file (D44): 858 files, every PFS page and sector HMAC verified. `eboot.bin`, `gow1.self` and `gow2.self` prepare with their libraries, the firmware closure and the original Shell (D46). From its LiveArea the collection's menu starts either game, and both reach their first fight: scripted touches and buttons attack, the hits are counted, and the pictures were checked by eye. With the GPU renderer (D49) on an 8-core host with a discrete GPU, both fights held an average of 29.9 frames per second in 23 (GoW1) and 28 seconds of scripted play, with 20 to 22 ms of work per 33 ms frame on the busiest thread and no declined draw. The same GoW2 fight fell to 23 while other programs kept 10 of the 16 hardware threads busy. The sound was produced but not compared or heard. Videos, saves, the rest of both games, other GPUs and Linux or macOS sessions were not checked |
| Bullet Girls 2 PCSG00568 | PKG and its public PARAM.SFO agree on content ID JP0367-PCSG00568_00-BULLETGIRLS20000 | Version 01.00, category gd, Japan | Installed from the PKG and its license file (D44) and prepared with the original Shell (D46). From its LiveArea it shows the original dialog that asks for a network account, which Cancel closes. It then reaches its title, menu, story dialogues, team selection and first tutorial mission, where scripted buttons walk, aim, shoot and pause, and the shadow map is drawn. Its automatic save is read back in a new session. The PS button returns to the LiveArea and Continue resumes the game, in its menu and in the mission. With the GPU renderer (D49) on an 8-core host with a discrete GPU, 76 seconds of scripted play in that mission held 59.5 frames per second. No draw was declined in an earlier session of the same mission. Pictures were checked by eye. The sound was produced but not compared or heard. The mission was not finished; later missions, trophies, add-on content and network play were not checked |

PCH-1000 is the initial semantic target. On 2026-12-29 the virtual PCH-2000 (D53) ran the original
Shell on Windows x64: a new console reached the initial setup, and an already configured one its
LiveArea. LEGO The Hobbit (PCSB00503) then started from that LiveArea with scripted input, saved on the
card and entered its first level in a 220-second session without a declined draw.
The virtual PS TV (D53) ran the Shell the same day: a configured console, with controller buttons only, showed both
home pages, opened application pages, and started Settings, entered one of its options and went back. A new one went
through the first setup screens up to the one after the date and time. LEGO The Hobbit then started from the LiveArea of
the configured console with controller buttons only, saved on the card and entered its first level, where the directional
buttons moved the character, in a 228-second session. The GPU renderer declined 1102 of 309969 draws, which the software
renderer drew. Setup was not completed, and there is no television: the picture stays 960×544. Labels that used to be missing there, such as Browser, are drawn since
translated code keeps the order of memory accesses of different sizes; the PCH-1000 lacked that label too and its home
screen was not looked at again. Physical reset has not been validated.
Homebrews use direct module entry and HLE without firmware boot.

Hosts on 2026-12-24, with the self-installed tools (D52). Release packages exist only for Windows x64.

| Host | State | Evidence |
| --- | --- | --- |
| Windows x64 | Interactive, distribution-qualified | The release workflow installs each package in a clean folder and runs an own module there (`tests/package_smoke.py`). From a checkout, the launcher installed every tool in an empty folder, without Python or a compiler in reach, and converted the firmware. The Shell started LEGO The Hobbit, compiled by LLVM 23.1.7, and scripted touches walked and fought through its first level. Two runs of 150 seconds there on an 8-core host with a discrete GPU: one held 30 frames per second in every ten-second interval with 19% to 37% of the time idle; the other fell to between 27.7 and 29.8 in its last 50 seconds, for a cause not established |
| Linux x64 | Interactive | From the command line, in WSL 2 with WSLg and the llvmpipe software Vulkan driver: tools, three homebrews, firmware setup, LEGO installed from its package, the original InitialSetup by touch, home screen, LiveArea, save slot by keyboard and the introduction video of the first level. SIGTERM ended the session with its state and save kept. The launcher was not built there, and no hardware GPU or sound device was used |
| macOS x64/ARM64, Linux ARM64, Windows ARM64 | Compiled | Runtime and translator compile for each, and the translator links. Nothing was executed. Games are refused on Windows ARM64 for lack of a pinned SDL2 |

Direct framebuffer samples do not exercise GXM/USSE.

For offline dependencies run `python scripts/firmware_dependencies.py <inventory.json> vs0/vsh/shell/shell.self vs0/sys/external/libpaf.suprx vs0/sys/external/libpvf.suprx os0/kd/sysmem.skprx os0/us/libgxm_es4.suprx --symbols`.
These are export candidates by library, NID and kind, not runtime bindings. On 3.74
six Shell imports lack matching exports in the inventory. PAF references 101 GXM
and 18 PVF symbols. PVF references 19 FreeType symbols.

On Windows x64, 21 texture descriptor operations matched the return value and
16 descriptor bytes of their offline-compiled 3.74 SceGxm exports across 4,608
inputs each. This shares the AOT implementation and is not hardware validation.
Three original packed F16 fragment programs (one Shell and two PAF) paired with a
PAF vertex program passed a synthetic 960×544 software quad and stride-padding
comparison. The draw state and geometry were supplied by the test. Owned fixtures
check V16NMAD and P8 POINT/LINEAR sampling bit-exactly; the Shell logo frame comes
from the original run and is not committed.

## Reproducible corpus identity

VitaSDK samples: fe8fbef570f3280586c0c20157146e3faefb2181. Original sources
were not modified. CC0 sample code, separate BSD debug font and SDK/library
licenses are distinguished in [notices](../THIRD_PARTY_NOTICES.md).

| Input | SHA-256 |
| --- | --- |
| ctrl_sample.self | 0e2c4f7554c8b4d7d8fcc91e5dfd7f8ca715ec1d7782ee19eb7eb267e4250872 |
| audio_sample.self | 7c9628a06a713e757697e3de62f861164af82ddddd6a59dba81ef0603925b0e1 |
| gxm_probe.self | f3dd7f25a93cab286ed60348acecbd751ef6a4a1e1fdb41c31be1421022d5761 |
| gxm_transfer.self | a5344bd26369d754ea314b344d6b02f96745155cecf3a6d4555e3c3c35c68cd0 |
| module_probe.self | aafa5225dcb9e90076c65768d86ad81d15f71117355e060757310cd8845021e7 |
| User's PSVUPDAT.PUP, 133,834,240 bytes | 6ef6dc8da6db026f28647713e473486d770087a605c52a8d751bfca7478386cf |
| Original vs0/vsh/shell/shell.self | b5fd5a6715779260e513106446b9d3dd744fd1d1418b2fed8fd6aedab166640e |
| Converted original SceShell ELF | 04902ccb5eac43b512f3996b4537e8c797bf8724b90fe9da5e64df3d12f329bd |
| User's PKG, 1,694,979,072 bytes | af86088cfa855a4f4cf9db6871b6827eea2f7b04b74658ede0e28b942e2aecb0 |

Host: Windows x64, clang-cl 22.1.8, MSVC 14.44.35207 libraries and Windows SDK
10.0.26100.0. Native guest output uses /std:c++20 /Od /MD /fp:strict /EHsc;
the runtime uses the incremental CMake Release build. Compiler binary, flags,
headers, preparer, NID database, AOT tool, runtime and native artifact hashes are
checked in local preparation receipts. See [testing](testing.md).

The commercial package declares 322 items. The bounded public metadata reader
checked the embedded PARAM.SFO against its declared SHA-256
`1a14e1453a83112e9b2d4c9da12765b98c0a27cb91790fea81c29afcc0a97551`.
The package signature and entitlement remain unverified. Direct preparation of
the encrypted payload stops before module discovery. Its imports and dependencies
cannot be inferred from this metadata.

## Observed sessions

Bounded eight-second sessions used the same runtime without per-title changes.
Control replay: neutral at 0 ms, Right (0x20) at 1500 ms. Audio replay: neutral at
0 ms, Square (0x8000) at 1500 ms, release at 1800 ms. Recorded control run:
115,767,657 guest instructions, 476 presentations, 817 input reads, 673 nonzero
reads. Recorded audio run: 29,946,932 guest instructions, 365 presentations,
90,880 PCM frames and 147,456 nonzero channel samples. Counts depend on host load;
they do not measure Vita timing or unique guest-rendered frames.

An earlier 25-second square-wave session produced 293,120 PCM frames and
551,936 nonzero channel samples; the maintainer explicitly confirmed audible
playback in this chat. A neutral-input audio session produced zero nonzero samples.
No host tone generator replaces the original guest waveform code. Framebuffer
bytes, counters and fault evidence stay local in .local/prepared/<input-sha256>/.
Input evidence is virtual: replay, and an SDL virtual controller whose stick and buttons moved,
fought and used objects in LEGO The Hobbit. Physical keyboard/controller acceptance has not been established. A bounded session ending is not guest completion.

## Original library execution

Both unchanged samples were also prepared with the original 3.74
`os0/us/libkernel.suprx`, rebased offline from 0x81000000 to 0x82000000 with
1,084 validated relocations. Its initializer executes on a separate guest thread
and exits that thread successfully before application entry. Exact NID bindings
route calls to original native-prepared exports in the same console state.

| Identity | SHA-256 |
| --- | --- |
| Original libkernel.suprx | 6a444f3a00b8bc93c1b1ef2a0b3db55c1a9814d16e960487d1c81e5bac1127b8 |
| Converted input ELF | 1485976785b053490b14b71ac518d538af6920c18905331e6b712b2bb6c5652a |
| Relocated ELF at 0x82000000 | e0ef9b923f65f808b5492efaa4dd4d2895dda4c98877435ce166f18bfe5bca73 |

Recorded eight-second control session: 117,980,077 total instructions, including
1,736,131 in original SceLibKernel; 459 presentations and 677 nonzero input reads,
with Right displayed. Recorded audio session: 30,260,083 total instructions,
including 214,378 in SceLibKernel; 354 presentations, 91,136 PCM frames and
150,016 nonzero channel samples after replayed Square. WinMM playback succeeded;
the earlier human audible confirmation remains a separate observation.
Each session records one successful exclusive store and one barrier.

Before software transfers were implemented, the separate GXM probe also initialized
this library, executing 53,668 of its instructions, then stopped at sceGxmInitialize.
There is no GXM shader/rendering pass or original shell claim. These sessions
do not establish physical input, preemptive scheduling or hardware timing fidelity.
See [commands and limits](testing.md#original-library-execution).

## Software GXM transfers

The project-owned transfer homebrew executes its original guest instructions
alongside original SceLibKernel. It asks GXM to fill two colored regions in a
scratch buffer, copy a rectangle to the display buffer and fill a central stripe.
Replay Right changes the requested colors. The runtime implements these actual
operations over mapped shared memory; it contains no test-pattern or title logic.

In the four-second Right session, 6,340,023 guest instructions produced 160
presentations and 153,312 input reads (98,597 nonzero). SceLibKernel executed
2,813,302 instructions. GXM recorded eight fills, two copies and two finishes,
covering 3,313,664 pixel writes. A neutral four-second control recorded four
fills, one copy and one finish, covering 1,656,832 pixel writes. Every one of the
522,240 final pixels matched the expected guest-requested colors in each session,
including the border and copied rectangle. These are device transfers, not USSE
shader execution or timing fidelity. Final PPM SHA-256 values:

- Right: `6518784a4f04c47bd54df32c1ef110348485aa0ff77318f3c683bd63f99c63bb`.
- Neutral: `46225c3a5f910709f7d2908f10afc84135cf6da7c753f5e948eaf1ae1f1d16ef`.

The unchanged initialization probe now passes initialization/termination and
process exit through original SceLibKernel: 54,037 instructions, including 53,714
in the original library, with guest exit status zero. Software scenes and draws are still missing. Unsupported GXM calls retain
explicit stops with module/GPU evidence.

## First GXM scene/shader pass

The GXM triangle sample velf has SHA-256
`04a84b6c13b228411b882a3e9df054097e523142c6e24a0ff79934d7a7afda35`. Its symbols
and strings match `gxm/triangle` by Sergi Granell in vitasdk/samples (commits
41f1fa5 and dff5dc1, removed in 6b1daa9), which that repository licenses as CC0.
The exact build of this binary cannot be verified; its GXP shaders come from the
proprietary compiler, so the velf and GXPs stay local. It now serves as D6's
reviewed shader homebrew.

It runs with original SceLibKernel and the four GXP primary programs prepared
offline (`--shader 0x81020014 0x81020110 0x81020228 0x81020314`). The shader
patcher creates vertex and fragment programs with the original 3.74 host/USSE
sizes, references and lists. Each frame runs BeginScene, a clear draw, a triangle
draw, EndScene and a display-queue flip. Every vertex and fragment executes the
prepared original USSE code; nothing is substituted.

- Four-second run: 63 scenes, 126 draws, 441 vertices, 42,154,560 fragments and 61
  displayed entries.
- The 960×544 `frame.ppm` has SHA-256
  `2acc2f019f7a2b1bdd0bc2956f77d9366228b8b357a17701c6c5e59fe9ce38d5` on every run.
  It matches an independent Python rasterization of the same vertices exactly:
  white clear, 146,856 non-white triangle pixels, maximum channel difference 0.
- With replayed Start at 2000 ms (`.local/start-exit.input`), the sample leaves its
  loop, frees its resources and exits with guest status 0 after 30 scenes.

Fidelity limits:

- Patched PDS/USSE bytes are not generated in USSE memory; only sizes and accounting.
- F32→F16 rounds to nearest even and F16→U8 clamps and rounds; hardware rounding
  is unverified.
- Rasterization assumes 8 subpixel bits, the top-left rule and pixel centres.
- Draws write pixels immediately rather than at scene end; the vblank is a 60 Hz grid.
- Only F32 attributes, triangle lists/strips, U16/U32 indices, one audited fragment
  input layout and F16x4→UCHAR4 output are implemented. Depth, stencil, blending,
  clipping, culling, textures, secondary programs and guest USSE callbacks stop
  explicitly.

The ctrl, audio and transfer regressions still exit with status 0, and the
Right/neutral transfer hashes above are unchanged.

### Offline discovery in firmware 3.74

An unrestricted register-copy heuristic exceeded the Shell site budget.
Track aliases through member initialization and use relocated table slots
to recover Thumb targets. With identical entries and matching code, data
and edge sets, dense mode/IT tracking reduced a single Shell scan from
4.397 to 2.864 s and Paf from 3.059 to 1.691 s before the last alias fix.
These are individual Windows x64 scans.

[Ghidra](https://github.com/NationalSecurityAgency/ghidra) cross-references
could independently check constructor stores. [angr CFGFast and CFGEmulated](https://docs.angr.io/en/latest/analyses/cfg.html)
could compare static edges and selected unresolved calls respectively.
Neither tool was run. Compare on relocated bytes with identical entry modes
and distinguish inferred edges from observed calls.

### Embedded shaders in firmware 3.74

All 16 SceShell and 97 ScePaf signatures passed GXP 1.5 extent, table and name
checks (44 vertex, 69 fragment). No structural false positive or unknown version
was observed. By first failing check, 91 have unsupported flags, 5 require
texture/buffer/scratch state, 3 require secondary or multiple phases, 2 exceed
register/count support and 4 reach unsupported USSE words. Eight lower offline.
These are candidate counts, not a first-frame trace.

The [MIT open-shacccg inspector](https://github.com/frangarcj/open-shacccg/blob/26da8ebc44717147d002c60d4a80cd6604aace7f/tools/gxp_info.py)
corroborates field-relative ranges. Its [backend coverage](https://github.com/frangarcj/open-shacccg/blob/26da8ebc44717147d002c60d4a80cd6604aace7f/research/BACKEND_COVERAGE.md)
describes compiler output, which cannot establish execution support here.
No upstream implementation was incorporated. Preserve the 0x98 start of 1.4 descriptors
seen in libvita2d. Its seven compiled samples include one supported color
fragment, two texture fragments stopped at flags, three vertex programs stopped
at USSE and one clear fragment stopped at phase handling. A test quad pairing
the Paf vertex at 0x823324d8 with libvita2d color_f produced 128 pixels of
0x400080ff with untouched stride padding on the software GPU. This exercises
uniform transfer and alpha output, without blending or a Shell-issued draw.

## Original shutdown execution

After the original module-list blocker was fixed, both unchanged VitaSDK samples
completed their own cleanup and exited with status zero, before the six-second
session limit. Control replay used Right at 1500 ms, neutral at 2500 ms and
Select+Start+L+R (0x309) at 3000 ms. Audio replay used Square at 1500 ms, release
at 1800 ms and Start (0x8) at 3000 ms. The control run recorded 45,693,471
instructions and 173 presentations; the audio run recorded 12,219,580 instructions,
138 presentations, 36,608 PCM frames and 38,400 nonzero channel samples.
Original SceLibKernel executed 704,826 and 134,872 instructions respectively.
The original debug-screen finalizer disables scanout with a null framebuffer,
then frees the buffer; original library code also deletes actual lwmutex objects.
These runs end with `guest_process_exit status=0`, not `bounded_session_end`.
These latest sample/transfer records use code checkpoint `140c952`; original
SceShell under the same runtime stops on its explicitly unspecified wakeup factor.

The separate module probe executed 54,100 instructions and exited zero after
requiring a nonempty ordinary list, unique positive UIDs and correct one-entry
truncation. Root and original LibKernel held UIDs 2 and 3 in these sessions.
The loader uses default load flags zero, so the original exit code's 0x80 filter
correctly finds no members of that load class; ordinary enumeration still returns
the two registered modules. Unit regressions also exercise a member of the
0x8000 loader class. List results come from registered modules and their load flags;
the original shutdown code executes. The transfer homebrew also exited zero after replayed
Start, retaining its real GXM work. Dynamic module lifecycle, module-info queries,
multiple guest processes and return to original LiveArea remain unimplemented.

After D7 reachability preparation, both unchanged samples were rerun with original
SceLibKernel and the same exit replays: control exited zero after 39,365,321
instructions / 171 presentations, and audio exited zero after 11,539,348
instructions / 135 presentations / 34,560 PCM frames / 34,304 nonzero channel
samples. These are new native runs; the earlier human audible confirmation remains
a separate observation. The transfer homebrew also exited zero after 4,915,963
instructions. Its bounded Right/neutral controls again matched all 522,240 final
pixels and retained the same hashes above. No USSE scene/shader pass is implied.

After the demand-start/process-metadata changes, both unchanged samples
again exited zero: control recorded 36,920,227 instructions / 170 presentations;
audio recorded 11,116,646 instructions / 133 presentations / 33,280 PCM frames /
35,328 nonzero channel samples. Separate Right/neutral GXM sessions again matched
every final pixel and the hashes above, with eight/four fills and two/one copies.
These runs preceded the subsequent VFP list correction. They repeat native execution and host audio submission;
the earlier human confirmation remains the audible observation.

## Original firmware progress

External portable Vita3K build 4541 (825a2ff275e968c81906624f8ab559b622dfafcd)
extracted the provided PUP offline to firmware/3.74/, preserving the PUP. The
CLI completed with exit 0 and 100% progress, identifying version 3.74, build
571880 and 36 entries. The result contains 1,542 files / 112,985,448 bytes,
including original shell code, RCO resources and system libraries.

External MIT sceutils 0.1.0 converted original modules to local ELF derivatives.
The inventory initially contained 269 modules. Reading the exported bootimage
directory adds 56 embedded modules, giving 325 modules: 313 ARM inventories and
12 rejected non-ARM modules. SceShell has 89 imported libraries, 2,541 function
imports and 49 variable imports, with two export libraries. Six imported symbols
now lack a matching provider in this inventory, reduced from 357; this does not
prove the original firmware lacks them. Kernel/HLE providers and inventory coverage
still need work. No TLS-variable imports were counted in this shell. Ordinary variable
providers now bind offline: the exact user-mode closure contains SceLibKernel,
SceShellSvc, SceNpCommonPs4, ScePaf and SceCommonGuiDialog. SceShell's 49 variable
imports require 54,101 checked relocation writes; original function bindings total
1,497 across the six-module bundle. This is preparation evidence, not a shell pass.
Unknown segment attributes in other modules are preserved by inventory and
rejected for execution.

D7 reachability preparation and native compilation completed for this bundle.
The loader preserves the original LIB0 `module_start` ISA bit and checks the
module-info offset. Original SceLibKernel initializes in 84 instructions. During
SceShellSvc initialization, actual named-object absence triggers the firmware's
clipboard-unavailable warning, emitted through original SceLibKernel formatting
and callbacks to a registered stdout stream. No clipboard semaphore or successful
IPC reply is invented. The explicit `other` process-budget context passes the
observed current-descriptor comparison.

Execution stopped at an unprepared original SceLibKernel formatting callback,
PC/mode `0x820089bd`, with the recorded module hash and register context. An
explicit offline `--entry` pass prepared that callback. Subsequent execution
created six real message pipes with 114,688 bytes of kernel buffers, semaphores
and event flags, then stopped at another unprepared callback, PC/mode
`0x82013417` in SceShellSvc. LibKernel and ShellSvc had executed 32,597 and
1,754 instructions respectively. The running session performs no decoding,
compilation or automatic continuation. SceShell itself had not executed at that stop.

Preparing both recorded entries and adding original SceDriverUser (ELF SHA-256
`7a7bbaa1452bf604ee83d65011de956a892413aff6e1b456da2683d38700439b`)
gives 1,653 exact original function bindings. SceDriverUser's initialization polls
the uninitialized motion device and uses actual timed guest waits. LibKernel,
DriverUser and ShellSvc complete initialization. The original ShellSvc code emits
its IPC-server-unavailable warning after AppMgr reports the absent direct-entry
launch context. Their instruction counts at the next stop were 35,330, 179 and
1,929 respectively. The next module, Paf, reads null start arguments after two
instructions. Its loader argument/lifecycle contract is the current blocker;
zero-filled fake arguments were not supplied. The module-lifecycle proposal D8
was awaiting maintainer validation at that stop. Original SceShell had zero executed instructions then.

After the instruction to continue with D8, Paf/Common GUI Dialog were registered
as demand-started system modules. The next original session executed 96 SceShell
instructions, including its request for Paf with a 24-byte argument block. Paf
executed 223 instructions on its guest initializer thread and reached the
unimplemented GetExtraTty import. The caller remained waiting and Paf remained
`starting`; it was not marked initialized. No start arguments were fabricated.
This demonstrates initial original SceShell code execution, not LiveArea rendering.

Further original execution passed the absent extra TTY, the low system timer,
ARM/Thumb VSHL immediate, invariant registry defaults, separate game/non-game
classification and privileged model queries. The registry manifest admits 36
invariant integer defaults and leaves 27 other/context-dependent parameters
unresolved. The original Paf requested accessibility `large_text`; its original
invariant value was supplied without inventing regional settings. At the next
recorded stop Paf had executed 11,769 instructions and requested
`sceKernelGetModelForCDialog`; SceLibKernel had executed 40,722 instructions.
After that getter was implemented from the original shared model word, Paf reached
14,387 instructions and stopped at a VFP increment-after store without writeback,
PC/mode `0x820b7389`. SceLibKernel had reached 41,954 instructions. Paf was still
`starting`, SceShell's caller was waiting and GXM was not initialized.
After preparing the VFP correction, the original store completed and execution
reached VSHR.u64 at `0x820b8aad`. The shared offline emitter now has focused native
regressions for both operations; original execution must still validate each new
prepared artifact and expose the next blocker. VSHR then passed in the original
Paf path, which reached vector OR/move at `0x820b8b65`. After preparing the logical
operation correction, Paf reached RBIT at `0x82060d3b`, with 18,907 completed
Paf instructions, 43,523 SceLibKernel instructions and the same 96 SceShell
instructions. This record includes the interrupted native batch; older per-module
fault counts were lower bounds that omitted that batch. GXM remained uninitialized.
RBIT subsequently passed. Paf completed its original initializer with status zero,
and the waiting SceShell caller resumed. At the next stop, `vshSblAimgrIsDolce`,
SceShell had executed 65,495 instructions, Paf 547,012 and SceLibKernel 280,124.
These Paf counts include calls after its initializer returned. Common GUI Dialog
remained mapped without being started, and GXM remained uninitialized.
The privileged Dolce query then passed for the initial retail PCH-1000 profile.
SceShell reached `_sceKernelCreateLwCond` after 103,488 instructions. Following
real condition-object creation, it reached a NEON floating-point vector multiply
at `0x811440b9`, with 109,429 SceShell, 552,803 Paf and 283,187 SceLibKernel
instructions. GXM still had not initialized; there were no original UI pixels.
The native-prepared VMUL.f32 then passed in original SceShell execution. The
next stop was VRECPE.f32 at `0x81155813`, with 114,522 SceShell, 553,341 Paf
and 283,465 SceLibKernel instructions. The following original VRECPS refines that
estimate; its precision must match Armv7 rather than a host reciprocal/division.
VRECPE and VRECPS subsequently passed in original execution. SceShell printed
its original release/build identification and reached `sceKernelPowerLock(0)`.
At that stop it had executed 213,115 instructions, Paf 793,786 and SceLibKernel
386,782. GXM remained uninitialized, and no original LiveArea pixels had appeared.
PowerLock(0) then retained one console lock and the original SceShell reached
PowerTick(0), with 213,126 SceShell instructions. The lock's process ownership was
corroborated through the original Processmgr process-local-storage getter; it is
shared by threads of that process.
The default tick then passed and SceShell requested the privileged power-switch
policy setter with mode 4. The service has one argument; the other live register
is not a hold-time parameter. Power callbacks and suspend/resume remain unvalidated.
The policy setter passed and SceShell reached `_vshRtcSetAlarmTick(NULL, 1)`
after 213,135 instructions, requesting alarm cancellation. The original 3.74 RTC
and Syscon driver paths were inspected before implementing that supported write;
alarm arming and callback behavior remain explicit unsupported paths.
The cancellation passed in original execution. SceShell next requested
`vshPowerGetWakeupFactor` after 213,137 instructions. The getter retains the
original permission check and raw shared word, but no hardware/startup source is
selected. It stops on unspecified state. The explicit direct-entry startup
proposal was subsequently approved under [D9](architecture.md#d9--explicit-console-startup-context).
The original native session reproduced that precise missing-descriptor stop at
`0x81457828`, NID `0x718b98bb`, after RTC cancellation. The checked startup value
has not been fabricated to advance past it.
After D9 approval the session was prepared again and run with
`--startup-context direct-entry`. The receipt records `startup_context=direct-entry
wakeup_factor=0x0`. The original wakeup query passed. At 213,147 SceShell
instructions, SceShell called `sceRegMgrGetKeyInt` for `/CONFIG/SYSTEM/initialize`
at `0x81457928`. The firmware default is 0 (initial setup not done). A configured
console stores another value. The named read stops; no value was supplied. The
registry store proposal is [D10](architecture.md#d10--persistent-console-registry-store).
After D10 approval the store was created with 277 invariant integer keys. The read
returned `initialize=0`. SceShell then passed `sceSblPmMgrGetCurrentMode` (DIP 98
clear) and `vshSysconIsIduMode` (consumer unit) and read more registry keys. At
213,194 SceShell instructions it requested `/CONFIG/DATE/date_format`. That default
differs between region overlays, and no console region had been selected, so the
read stopped. Original RegMgr derives the region from the product code. The
maintainer chose retail code 0x104 (UC2), and the store was recreated with 307
keys. SceShell then read `date_format=2` and more DATE settings. It created a
thread callback and registered it with RegMgr, watching
`/CONFIG/DATE/date_format` and other keys, and started it. At 213,341 SceShell
instructions it called `_sceRtcGetCurrentClockLocalTime`. That call needs a
console wall clock. After D11 approval the session RTC base tick was
2026-12-09 UTC, and the read returned the local date. Libkernel's division
helpers branch with Thumb `MOV PC, Rm` into an unrolled table. The AOT treated
that write as interworking (an ARM-state miss) and lacked SMMUL. Both are fixed
in the shared translator, and the two 32-entry divide tables are explicit
offline entries. At 213,800 SceShell instructions SceShell called
`sceRegMgrSetKeyInt("/CONFIG/DATE", "summer_time", 0)`. After the RegMgr key
attribute audit, the setter follows the original access, mode-mask and
unchanged-value rules. Writing the current value returned 0 without touching the
store. At 213,823 instructions SceShell called
`_vshAppMgrSystemParamDateTimeSetConf`. The audit shows VshBridge copying 20
bytes from user memory and checking for a system program. AppMgr then stores them
under its mutex; it does not touch RTC. SceShell passed date format 2, time format
0, time zone 12, offset −300 minutes and summer time 0. It then called
`vshRtcSetConf(1, 1, −300, 0)`. That call validates its ranges and sets RTC's
formats and offsets, so local time is now UTC−5 for the stored UC2 zone. The
registry (307 keys) and the clock offset file were unchanged. At 213,864
instructions SceShell calls `vshIdStorageLookup(0x116, 0, buffer, 4)`. That needs
per-unit IdStorage data. Under
[D12](architecture.md#d12--console-idstorage) the maintainer declared that leaf
absent, so the lookup returns the original 0x80230005 and SceShell continues.
`sceKernelCheckDipsw(0xb9)` follows Sysmem: bits 0x40–0xff need the
system-program capability, and the retail profile's DIP bits are clear.
`_sceKernelGetRandomNumber` follows SblSsMgr's checks and copy rules. The host
CSPRNG stands in for the hardware RNG. SceShell's own unrolled division tables
(at 0x8137cff8 and 0x8137d280) were AOT misses; their 64 Thumb entries are now
explicit offline entries. Kernel timers follow ThreadMgr 3.74. Create checks
attributes (0x8002000e) and option size (0x8002000b). Start and stop return whether
the timer was running. SetTimerEvent checks type ≤ 1 (0x8002000c) and a non-null
interval (0x80020006). SceShell arms a 500 ms periodic event.

Guest threads follow ThreadMgr 3.74. `sceKernelCreateThreadForUser` copies the
0x18-byte LibKernel parameters. It checks option size (0x8002000b), affinity
(0x80028025), attributes (0x8002000e), priority (0x80028023) and stack size
(0x80028024, rounded to 4 KiB). The thread is created dormant. Relative priorities
0x100000e0–0x1000011f are based on 160 for the built-in full-game budget (ProcessMgr
creates it with type 0x1000000) and on 96 for others. Valid ranges are 64–191 and
64–251. `_sceKernelStartThread` copies the argument block to the new stack. The
main thread now takes its priority and stack size from the process parameter:
SceShellMain gets 0x100000ec (76) and 0x6000 bytes. Inherited priorities, options,
SDK-dependent stacks above 32 MiB and non-system callers stop.

The scheduler is still cooperative. Three virtual user cores (D42) each hold the best ready thread their affinity allows, and take turns one dispatch budget at a time.
`_sceKernelWaitLwCond` releases the whole LwMutex count and blocks.
`_sceKernelSignalLwCond` succeeds without waiters. Otherwise the woken thread
queues on the LwMutex (kernel waiter count at +4) and takes it back with its saved
count when unlocked through `_sceKernelUnlockLwMutex`. Wait timeouts and
contended-lock timeouts stop. `vshRtcRegisterCallback` follows RTC 3.74: one
callback (0x80251003 for a second one), notified at once with argument 0 when no
alarm tick is armed. `sceKernelRegisterCallbackToEvent` keeps timer callbacks in UID
order (invalid callback 0xc00280a1). A timer's first expiry with registered
callbacks stops, because the expiry notification is not audited.
`_sceRtcGetCurrentTick` returns the D11 UTC tick.

SceShell's main thread starts a worker (priority 106), then waits on an LwCond.
The worker registers the RTC callback and a callback on the 500 ms timer, and starts
it. Paf then unlocks an LwMutex that has a kernel waiter. LibKernel's
`sceKernelUnlockLwMutex` fast path tail-calls through a Thumb
`movw/movt r12, #0; bx r12` veneer at 0x81000482. Seven such veneers
(0x810002ac, 0x81000312, 0x81000482, 0x810004fc, 0x8100078e, 0x810007c4,
0x81000816) are zero in the original SELF too. Its three segments decrypt and
decompress to exactly the converted ELF: complete zlib streams, nothing lost.
They are not dead code. They are the slow paths for unlock with kernel waiters
(+4 nonzero) or invalid arguments, for a foreign-thread TLS lookup, and for the
process-time paths taken when the `_sceKernelGetTimer5Reg` pointer is null.

Three independent decodings of the compressed relocation stream agree on all 1084
rows: ours, psp2rela's layout and Vita3K's. None covers the veneers. The binding
comes from the function import stubs instead. Each 16-byte stub's fourth word
points to a reference table. ModuleMgr's import writer (0x81009c94) reads the
16-byte stub and, for nonzero word 3, calls 0x81009514 with the stub address.
That function treats code 0xff (RBASE) as a no-op. Every other row, such as
THM_MOVW/MOVT, receives the stub address plus its addend; target segment 0xf or
out-of-range offsets are rejected. Preparation now applies these tables offline
with the existing checked variable-reference reader. Six LibKernel stubs carry
tables, and they bind the seven veneers to `sceKernelGetThreadTLSAddr`,
`_sceKernelGetThreadCpuAffinityMask`, `_sceKernelUnlockLwMutex` (twice) and the
process-time `*Core` imports. Stubs without a table, and the homebrew corpus, are
unchanged.

The contended unlock now reaches `_sceKernelUnlockLwMutex`. The worker thread
then calls `sceKernelWaitSemaCB`, which goes straight to `_sceKernelWaitSemaCB`.
ThreadMgr 0x81011bc0 handles `WaitSema` and `WaitSemaCB` alike:
- Need ≤ 0 or above the maximum returns 0x8002000f.
- A CB wait first runs the thread's notified callbacks (0x8100c110) with
  (notifyId 0xffffffff, count, argument, common). Count and argument are cleared
  before the call, and a nonzero return deletes the callback.
- Tokens are taken unless a queued waiter goes first (0x81011b88): any waiter in
  FIFO order, or one of equal or higher priority with attribute 0x2000.
- Otherwise the thread blocks. `SignalSema` (0x810125a8) hands tokens to waiters in
  queue order until one does not fit.
- `ksceKernelNotifyCallback` wakes an owner blocked in a CB wait with 0x800280a2,
  and the wait then reruns its callbacks.

The runtime keeps a blocked thread's PC on the import stub, so a grant or a
callback wake re-enters the same service. Timeouts, deleting a semaphore with
waiters, and polling with waiters stop explicitly. The worker now delivers the
pending RTC callback and continues. The main thread's SceShellMediaDetectMgr then
calls `sceIoDevctl("sdstor0:", 3, "xmc-lp-act-entire", 18, NULL, 0)`. SdStor 3.74
`vfs_devctl` (0x810035d1) maps the `xmc` prefix to all external media. Command 3
runs an ACMgr check, then marks the memory card and `usd` slots active. The
Sysroot query that would add the game card slot returns 0 on 3.74, so that slot
is never marked. The call itself returns 0; detection and mounting then follow
whatever media is physically present. With D13 the runtime keeps those
activation flags as console kernel state, and the call returns 0. SceShell then
opens `sdstor0:int-lp-ign-userext`, the internal memory card partition, as a raw
block device. With D14 that partition is declared absent, so the open returns
0x80010013 and SceShell skips the internal-card path. It then completes its media
detection setup:
- `vshIoCreateMountEvent` for ux0 (0x800) and mount point 0x900. IoFileMgr init
  registers 0x100–0xe00 unconditionally.
- `sceKernelRegisterCallbackToEvent` on those events. They are event objects
  like timers, and with empty slots no mount fires them.
- `sceIoGetstat` on `ux0:` and `gro0:`. Both return 0x80010013 with a zeroed
  stat, because the declared-empty memory card and game card slots leave them
  unmounted.
- `vshIoCreateErrorEvent(0x200, 1, info)`.

The main thread now passes `_sceAppMgrDeclareShellProcess2` under D15.
The application table records the shell and the watchdog is armed.

Extractor/converter are separate preparation tools. Vita3K code is not linked,
bundled or used as a second execution runtime. Firmware, key data, generated
ELFs and per-symbol manifests are ignored. Hash identity is not signature or
entitlement verification. Original LiveArea remains mandatory; no UI pixels have
been produced.

## Evidence levels

Identified → imported → prepared → compiled → executes → pixels/PCM → audible
playback and input → gameplay → persistence → original shell/PS/resume → physical
reset are distinct claims. Native fixtures and CI establish only the contracts
they exercise. No target inherits certification from another.
