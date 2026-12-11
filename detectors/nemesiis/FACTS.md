# NemesIIS (CVE-2026-142748): what is known, and from where

Checked 2026-12-10. Every row names its source. Rows marked **lead** were read by the lead in a browser on
2026-12-09 and relayed: the research host cannot reach msrc.microsoft.com, slcyber.io, vulncheck.com or
huntress.com. Rows marked **read here** were read on the research host from the registry and from the image
layers themselves (`mcr.microsoft.com`, anonymous). Rows marked **inferred** are reasoning from the sources, not
something a source states. Nothing here was learned by running Windows.

## The advisory (lead)

| Fact | Source |
| --- | --- |
| Microsoft title ".NET Framework Remote Code Execution Vulnerability", Critical, CVSS 3.1 **9.8** (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H), CWE code injection (the detector reports CWE-94) | [MSRC CVRF 2026-Dec](https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec), entry CVE-2026-142748 (lead) |
| An unauthenticated crafted request to "an affected ASP.NET application running on .NET Framework that allows runtime compilation" runs code with the web application's permissions (usually `IIS AppPool\DefaultAppPool`); "any application using the runtime compilation pipeline could be affected". .NET 5 and later, .NET Core and ASP.NET Core are **not affected** | MSRC FAQ in the CVRF (lead) |
| At publication: Exploited No, "Exploitation More Likely". VulnCheck canaries saw exploitation from about 09:00 ET on 2026-12-09; Huntress reports exploitation in the wild and says CISA added it to KEV (not checked against the CISA catalog) | CVRF, [VulnCheck](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis), [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) (lead) |
| Root cause: ASPX compilation writes `#ExternalSource("<path>",<line>)` into the generated VB or C# code with the file path unescaped, so a crafted request path injects code | [Searchlight Cyber](https://www.slcyber.io/research/nemesiis), [write-up](https://www.slcyber.io/research/nemesiis-writeup), VulnCheck (lead) |
| The published path needs (a) legacy path handling, (b) the cookieless-session ISAPI filter `aspnet_filter.dll`, registered and on whenever ASP.NET 4 is registered with IIS, (c) a compilable VB `.aspx` at a predictable path (the WinSxS copies of `aspnet_webadmin` `default.aspx` on stock installs), (d) a site on the `%SystemRoot%` drive. Searchlight tested default IIS, default WSUS and default RD Web Access, Windows Server 2012 to 2025 | Searchlight (lead) |
| Legacy path handling is the AppContext switch `Switch.System.IO.UseLegacyPathHandling`. mscorlib defaults it to true when the application's **targeted** framework is 4.6.1 or lower; ASP.NET takes the target from `<httpRuntime targetFramework>`, and without it the 4.0 behaviour applies (legacy on). `<compilation targetFramework="4.8"/>` with `<httpRuntime targetFramework="4.5"/>` is still legacy on: httpRuntime decides | Searchlight, [Microsoft Learn, path normalization](https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-path-normalization) (lead) |
| Interim mitigation, not a fix (needs `iisreset`): web.config `<appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false"/>`, or machine-wide in each Framework directory's Aspnet.config `<runtime><AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false"/>`; httpRuntime targetFramework 4.6.2 or later also turns it off but changes many other behaviours | Searchlight, Microsoft Learn (lead) |
| The exposure fact (never the verdict) reads an application's settings the way IIS inherits them: machine.config, the root web.config, then the web.config of **every URL level** from the site root down to the application (each level is the directory of the deepest application, then virtual directory, at or above it, plus the rest of the path), then Aspnet.config, then the httpRuntime targetFramework default. A `<location>` that sets appSettings or httpRuntime for the application or a level above it (in any of those files or in applicationHost.config), a parent's setting under `inheritInChildApplications="false"`, or a level that cannot be placed or read makes that application's exposure **unknown**: those are not evaluated | detector rule; IIS configuration inheritance (**inferred** from Microsoft's documented behaviour, not read here) |
| Indicators (not used for a verdict): w3wp.exe starting vbc.exe twice per request, App_Web_*.dll in Temporary ASP.NET Files soon after, requests for the WinSxS `aspnet_webadmin` `default.aspx`, w3wp children such as whoami, hostname, ipconfig, tasklist, net user, files like `C:\Windows\Temp\KB<digits>.tmp` | Huntress (lead) |
| Remotely, `X-AspNet-Version: 4.0.30319` / `2.0.50727` and `X-Powered-By: ASP.NET` show only that ASP.NET runs, never its update level. The detector has **no host mode** for this reason, and sends no request of any kind | lead; **inferred** |

## Fixed builds (MSRC CVRF "FixedBuild", security updates of 2026-12-08; lead)

The last column says whether a System.Web.dll installed by **that same KB** was read and carries exactly that
number (the image rows below). Only such a row clears a file. A row confirmed only by inference (the same build
number read under another KB on another Windows build) is still judged vulnerable below the number, but a file
at or past it is **unknown**, never fixed: a cleared verdict needs evidence, and .NET Framework servicing builds
being shared across Windows builds is a pattern, not a source.

| Product | Windows | KB | FixedBuild | System.Web.dll carries it |
| --- | --- | --- | --- | --- |
| .NET 3.5 + 4.6.2 to 4.7.2 | Windows 10 1607, Server 2016 (14393) | KB5134786 | 2.0.50727.8990 and 4.7.4152.0 | 4.7.4152.0: **yes** (ltsc2016 OS layer). 2.0.50727.8990: not confirmed |
| .NET 4.8 | Windows 10 1607, Server 2016 | KB5137295 | 4.8.4813.0 | **yes** (ltsc2016 4.8 layer) |
| .NET 3.5 + 4.7.2 | Windows 10 1809, Server 2019 (17763) | KB5137290 | 2.0.50727.9077 and 4.7.4152.0 | 4.7.4152.0: **yes** (ltsc2019 OS layer). 3.5: not confirmed |
| .NET 3.5 + 4.8 | Windows 10 1809, Server 2019 | KB5137289 | 2.0.50727.9077 and 4.8.4813.0 | 4.8.4813.0: **yes** (ltsc2019 4.8 layer) |
| .NET 3.5 + 4.8 | Windows 10 21H2/22H2 (19044/19045) | KB5137288 | 2.0.50727.9192 and 4.8.4813.0 | 4.8.4813.0: **not confirmed** (the same number is read under other KBs on 2016, 2019 and 2022; no Windows 10 binary of this KB read): at or past it is unknown |
| .NET 3.5 + 4.8 | Server 2022 (20348) | KB5137287 | 2.0.50727.9192 and 4.8.4813.0 | 4.8.4813.0: **yes** (ltsc2022 OS update layer read here) |
| .NET 3.5 + 4.8.1 | Windows 10 21H2/22H2 | KB5137285 | 2.0.50727.9192 and 4.8.9366.0 | 4.8.9366.0: **not confirmed** (the same number is read under other KBs on 2022 and 2025; no Windows 10 binary of this KB read): at or past it is unknown |
| .NET 3.5 + 4.8.1 | Server 2022 | KB5137284 | 2.0.50727.9192 and 4.8.9366.0 | 4.8.9366.0: **yes** (ltsc2022 4.8.1 image) |
| .NET 3.5 + 4.8.1 | Windows 11 24H2/25H2, Server 2025 (26100/26200) | KB5137282 | 2.0.50727.9192 and 4.8.9366.0 | 4.8.9366.0: **yes** (ltsc2025 OS layer, this KB's file). 25H2 (26200) gets the same KB per the CVRF, so its row is confirmed by the same read binary |
| .NET 3.5 + 4.8.1 | Windows 11 26H2 | KB5137299 | 2.0.50727.9192 and 4.8.10011.0 | not in the detector's table: the build number of 26H2 was not established; a 4.8.10xxx file on an unknown build is unknown |
| .NET 3.5 | Windows 11 26H1 | KB5138063 | 2.0.50727.9192 | not confirmed |
| .NET 4.8.1 | Windows 11 26H1 | KB5137297 | 4.8.9366.0 | **not confirmed** (no binary of this KB read; the same number on 2022 and 2025 is not evidence): at or past it is unknown. The detector files 26H1 under build 28000, which is also **not confirmed** (see Open) |
| Not in the CVRF | Server 2012 (9200), 2012 R2 / 8.1 (9600), 2008/2008 R2, Windows 10 1507 to 21H1, Windows 11 21H2 to 23H2, the retired Server semi-annual channel | none | none | Searchlight reports 2012 to 2025 affected: **vulnerable, no public fix** (ESU builds not listed), never "not affected" |

## What the images hold (read here, 2026-12-10)

Each image was read by digest from `mcr.microsoft.com`, every layer streamed in order and the version resource of
each copy read with the detector's own reader. A layer listed later replaces the file. Dated tags are single
`windows/amd64` manifests.

| Image | Digest, os.version | System.Web.dll (GAC_32 and GAC_64, same version in both) |
| --- | --- | --- |
| aspnet:4.8-20261013-windowsservercore-ltsc2016 | `sha256:67f04a11...5e05f`, 10.0.14393.9688 (config created 2026-11-10) | base layer 4.7.4136, OS update layer **4.7.4144**, .NET 4.8 layer **4.8.4805** |
| aspnet:4.8-20261208-windowsservercore-ltsc2016 | `sha256:0b102fc5...12772`, 10.0.14393.9782 (2026-12-08) | base 4.7.4136, OS update layer **4.7.4152**, .NET 4.8 layer **4.8.4813** |
| aspnet:4.8-20261013-windowsservercore-ltsc2019 | `sha256:c78040bf...b3d4d`, 10.0.17763.9487 (config created 2026-11-10) | base 4.7.4136, OS update layer **4.7.4144**, .NET 4.8 layer **4.8.4805** |
| aspnet:4.8-20261208-windowsservercore-ltsc2019 | `sha256:42062c66...5ad92`, 10.0.17763.9623 (2026-12-08) | base 4.7.4136, OS update layer **4.7.4152**, .NET 4.8 layer **4.8.4813** |
| aspnet:4.8-20261208-windowsservercore-ltsc2019, as rebuilt | `sha256:f08b7535...c3901`, 10.0.17763.9625 (config created 2026-12-10 21:23 UTC) | **4.8.4813** in both GAC copies; the tag now resolves here |
| aspnet:4.8.1-20261013-windowsservercore-ltsc2022 | `sha256:e4d434f9...6a8b`, 10.0.20348.5870 | base layer 4.8.4797, OS update layer 4.8.4805, .NET 4.8.1 layer **4.8.9344** (replaces the 4.8 copy) |
| aspnet:4.8.1-20261208-windowsservercore-ltsc2022 | `sha256:7cb5392d...6989`, 10.0.20348.6016 (2026-12-08) | base layer 4.8.4797, OS update layer **4.8.4813**, .NET 4.8.1 layer **4.8.9366** |
| aspnet:4.8.1-20261013-windowsservercore-ltsc2025 | `sha256:d76c82cc...e0f`, 10.0.26100.33822 (config created 2026-11-10) | base layer 4.8.9319, OS update layer **4.8.9344** |
| aspnet:4.8.1-20261208-windowsservercore-ltsc2025 | `sha256:71a1e2ff...0b4e7`, 10.0.26100.34029 (2026-12-08) | base layer 4.8.9319 (same base layer blob), OS update layer **4.8.9366** |

| Fact | Source |
| --- | --- |
| The December update raises **webengine4.dll** to the same build as System.Web.dll (2016: 4.7.4144 to 4.7.4152 and 4.8.4805 to 4.8.4813; 2025: 4.8.9344 to 4.8.9366). It leaves **aspnet_filter.dll** and **aspnet_isapi.dll** unchanged (2016: 4.7.3062 and 4.8.3761; 2025: 4.8.9221). The detector judges System.Web.dll and lists the others as facts | layers read here |
| Every .NET Framework file read sets **VS_FF_PRIVATEBUILD** (dwFileFlags 0x8) in its fixed version info, released builds included; it does not mark a private build here. The detector treats only VS_FF_PRERELEASE and VS_FF_DEBUG as "not a published build" | layers read here |
| In the layers, `Framework\v4.0.30319\System.Web.dll` and `Framework64\...\System.Web.dll` are **hard links** to the GAC copies (`Microsoft.NET\assembly\GAC_32|GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll`), and so are `mscorlib.dll` and `Framework64\...\Aspnet.config` and `Config\web.config`. ASP.NET loads System.Web from the GAC; the detector requires a GAC copy to clear | layers read here |
| `Windows\System32\kernel32.dll` in the image carries the image's Windows build in its file version, and mostly the same revision (10.0.14393.9782, 10.0.20348.6016, 10.0.26100.34029; the ltsc2022 20261013 image has kernel32 10.0.20348.5866 under os.version 10.0.20348.5870), and an older copy in the base layer (10.0.14393.8519, 10.0.26100.32230) is replaced by the update layer. On a filesystem the detector takes the build from kernel32.dll | layers read here |
| A Windows image leaves thousands of paths "not settled" by the engine (about 15,000 in each ltsc2025 image: hard links to files in other layers). The detector turns into unknown only a gap at a System.Web.dll copy, under a GAC `System.Web` directory or at a directory above them | `earlylight scan image` here |
| The aspnet images register ASP.NET 4 with IIS in `applicationHost.config`: `aspnet_filter.dll` filters for Framework and Framework64 (enabled by default), the `ManagedEngineV4.0_*` modules, `aspnet_isapi.dll` allowed, and one site, "Default Web Site", at `%SystemDrive%\inetpub\wwwroot` with DefaultAppPool (v4.0) and **no web.config**: legacy path handling is on by default, so the detector reports exposure "exposed" on every official aspnet image | ltsc2016, ltsc2019, ltsc2022 and ltsc2025 aspnet layers read here |
| Aspnet.config in the images has no AppContextSwitchOverrides; the root web.config sets no appSettings switch | ltsc2025 layers read here |

## Tags (read here from `/v2/dotnet/framework/{aspnet,runtime,sdk}/tags/list` and the manifests, 2026-12-10)

| Fact | Source |
| --- | --- |
| Dated tags: `4.8-YYYYMMDD-windowsservercore-ltsc2016` and `-ltsc2019`, `4.8.1-YYYYMMDD-windowsservercore-ltsc2022` and `-ltsc2025`. aspnet and runtime: `20261013` then `20261208` (no November tag). sdk also has `20261110`, which is before the fix | tag lists; lead |
| First fixed: `*-20261208-*`, configurations created 2026-12-08 | manifests above |
| A dated tag names the .NET Framework release, not the build. MCR rebuilds the **newest** dated tag of a line on later Windows updates and moves it: `20261013` configurations were created 2026-11-10, and on 2026-12-10 around 21:25 UTC every `20261208` tag moved to a rebuild (ltsc2016 10.0.14393.9784, ltsc2019 10.0.17763.9625, ltsc2022 10.0.20348.6019, ltsc2025 10.0.26100.34034). A superseded dated tag is not rebuilt (`4.8-20260908-windowsservercore-ltsc2019` is still the 2026-09-08 build). So `scan repo` judges a tag before `20261208` from its name, reads a `20261208` tag before it is called fixed, and `fix` shows the digest it read; parity pins digests | manifests and configurations read here, 2026-12-10 |
| During that move the registry answered the same tag with both digests within one `fix` run (`42062c66...` and `f08b7535...`); both were read and hold 4.8.4813 | `earlylight fix --dry-run` here |
| The floating `aspnet:4.8-windowsservercore-ltsc2019` resolves to the 20261208 ltsc2019 digest; the multi-platform `aspnet:4.8` index holds the 20261208 ltsc2016 and ltsc2019 images. A floating tag pulled before 2026-12-08 on a build host or node is still the old image, so `fix` pins the dated tag | manifests read here; **inferred** for caches |
| 3.5 dated tags end at `3.5-20250909-*`; the floating `runtime:3.5-windowsservercore-ltsc2016/2019/2022` were created 2025-09-09 and `-ltsc2025` 2025-04-25: no 3.5 image with the December 2026 update exists | tag lists, manifests read here |
| `runtime:4.7.2-windowsservercore-ltsc2019` was created 2025-09-09; 4.6.2, 4.7, 4.7.1 and 4.7.2 tags, the `YYYYMMDD-<line>-windowsservercore-*` tags of 2018 to 2019, `*-windowsservercore-10.0.14393.*` and the semi-annual channels (1709, 1803, 1903, 1909, 2004, 2009/20H2) are no longer published: vulnerable, no fixed tag under that name | tag lists; lead |
| `fix` targets exist for 4.8 on ltsc2016 and ltsc2019 and for 4.8.1 on ltsc2022 and ltsc2025 only. A frozen tag gets the 4.8 or 4.8.1 dated tag of the same LTSC as a labelled proposal (an in-place framework upgrade), never applied | tag lists; detector rule |

## How a runtime line is named (read here and **inferred**)

| System.Web.dll FileVersion | Line | Source |
| --- | --- | --- |
| 2.0.50727.x | .NET 2.0 to 3.5 (CLR 2), judged per Windows build | CVRF FixedBuild numbers |
| 4.0.30319.x, 4.6.81 to 4.6.1585 | 4.0 to 4.6.1, out of support since 2022: vulnerable, no fix (4.6.1 RTM is 4.6.1055 and its servicing builds stay in 4.6.10xx, for example System.Web.Abstractions.dll 4.6.1087.0 in a December 2016 update) | **inferred** from Microsoft's support lifecycle; Microsoft support KB file tables (web search here) |
| 4.6.1586 and later, 4.7.x | 4.6.2 to 4.7.2, serviced as 4.7.4xxx (4.7.4136 to 4.7.4152 in the images). **4.6.1586.0 is the 4.6.2 that Windows 10 1607 / Server 2016 ship inbox** (Windows 10 Anniversary Update builds 14393.51 to .187); the 4.6.2 redistributable for other Windows releases is 4.6.1590.0. So an unserviced Server 2016 System.Web.dll is judged on the KB5134786 (4.7.4152) row, not as out of support | images read here; 4.6.1586/4.6.1590: [File version history for CLR 4.x](https://learn.microsoft.com/en-au/archive/blogs/dougste/file-version-history-for-clr-4-x) (Microsoft Learn archive, seen in a web search here: the page itself did not load from the research host, and it lists clr.dll; that System.Web.dll of the same release carries the same build is **inferred**). An RTM-era ltsc2016 layer (`windows/servercore:10.0.14393.206`) is a foreign layer on go.microsoft.com, which the host cannot reach |
| 4.8.3761 to 4.8.8999 | 4.8 (4.8.3761 is aspnet_filter.dll's RTM build; 4.8.4805, 4.8.4813 in the images) | images read here |
| 4.8.9000 and later | 4.8.1 (4.8.9221 to 4.8.9366 in the images; 4.8.10011 is the 26H2 branch) | images; CVRF |
| A file past the fixed build but from another thousand-block (4.8.10xxx on a build whose fix is 4.8.9366) | unknown: another servicing branch | detector rule |

## How a Windows build is named

| Build | Windows | Source |
| --- | --- | --- |
| 14393 | Server 2016, Windows 10 1607 | image os.version (ltsc2016) |
| 17763 | Server 2019, Windows 10 1809 | image os.version (ltsc2019) |
| 20348 | Server 2022 | image os.version (ltsc2022) |
| 26100 | Server 2025, Windows 11 24H2 (25H2 files also report 26100) | image os.version (ltsc2025); **inferred** for 25H2 (enablement package) |
| 19041 | the files of Windows 10 2004, 20H2, 21H1, 21H2 and 22H2 (19041 to 19045 differ by an enablement package): judged on the 21H2/22H2 rows, with the name saying 2004 to 21H1 got no update | **inferred** |
| 9200, 9600, 6002, 7601, 10240, 10586, 15063, 16299, 17134, 18362, 18363, 22000, 22621, 22631 | releases the CVRF does not list | Microsoft build numbers (**inferred**) |

## Open (not established here)

- 2.0.50727 (the 3.5 runtime): whether System.Web.dll carries the FixedBuild numbers 8990, 9077 and 9192 is not
  confirmed: no 3.5 image after the fix exists. A 3.5 runtime below the number is vulnerable; at or past it, unknown.
- The Windows 11 26H1 and 26H2 build numbers. 26H1 is filed under 28000 (from the previous worker, unconfirmed);
  26H2 is not in the table.
- The KB file-information CSVs (support.microsoft.com) would confirm the client rows (Windows 10 KB5137288 and
  KB5137285, Windows 11 26H1 KB5137297) and 3.5; the host cannot reach them. Until then those rows never clear a
  file: at or past the fixed build is unknown.
