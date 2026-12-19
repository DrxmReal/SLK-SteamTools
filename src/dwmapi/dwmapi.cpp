// dwmapi.dll Proxy — dynamically forwards all exports to System32\dwmapi.dll
// Avoids PE forwarder self-loop ("DWMAPI.*") that caused Failed to load steamui.dll.

#include <windows.h>
#include <cstring>

extern "C" {
    FARPROC g_dwmProcs[103] = {};

    HRESULT WINAPI DwmFallbackStub() {
        return E_NOTIMPL;
    }
}

static HMODULE g_hRealDwm = nullptr;

static void LoadRealDwmapi() {
    if (g_hRealDwm) return;
    char sysDir[MAX_PATH] = {};
    UINT len = GetSystemDirectoryA(sysDir, MAX_PATH);
    if (len == 0 || len + 16 >= MAX_PATH) return;

    char fullPath[MAX_PATH] = {};
    strcpy_s(fullPath, MAX_PATH, sysDir);
    strcat_s(fullPath, MAX_PATH, "\\dwmapi.dll");

    HMODULE hReal = LoadLibraryA(fullPath);
    if (!hReal) return;
    g_hRealDwm = hReal;

    g_dwmProcs[0] = GetProcAddress(hReal, "DllCanUnloadNow");
    g_dwmProcs[1] = GetProcAddress(hReal, "DllGetClassObject");
    g_dwmProcs[2] = GetProcAddress(hReal, "DwmAttachMilContent");
    g_dwmProcs[3] = GetProcAddress(hReal, "DwmDefWindowProc");
    g_dwmProcs[4] = GetProcAddress(hReal, "DwmDetachMilContent");
    g_dwmProcs[5] = GetProcAddress(hReal, "DwmEnableBlurBehindWindow");
    g_dwmProcs[6] = GetProcAddress(hReal, "DwmEnableComposition");
    g_dwmProcs[7] = GetProcAddress(hReal, "DwmEnableMMCSS");
    g_dwmProcs[8] = GetProcAddress(hReal, "DwmExtendFrameIntoClientArea");
    g_dwmProcs[9] = GetProcAddress(hReal, "DwmFlush");
    g_dwmProcs[10] = GetProcAddress(hReal, "DwmGetColorizationColor");
    g_dwmProcs[11] = GetProcAddress(hReal, "DwmGetCompositionTimingInfo");
    g_dwmProcs[12] = GetProcAddress(hReal, "DwmGetGraphicsStreamClient");
    g_dwmProcs[13] = GetProcAddress(hReal, "DwmGetGraphicsStreamTransformHint");
    g_dwmProcs[14] = GetProcAddress(hReal, "DwmGetTransportAttributes");
    g_dwmProcs[15] = GetProcAddress(hReal, "DwmGetUnmetTabRequirements");
    g_dwmProcs[16] = GetProcAddress(hReal, "DwmGetWindowAttribute");
    g_dwmProcs[17] = GetProcAddress(hReal, "DwmInvalidateIconicBitmaps");
    g_dwmProcs[18] = GetProcAddress(hReal, "DwmIsCompositionEnabled");
    g_dwmProcs[19] = GetProcAddress(hReal, "DwmModifyPreviousDxFrameDuration");
    g_dwmProcs[20] = GetProcAddress(hReal, "DwmQueryThumbnailSourceSize");
    g_dwmProcs[21] = GetProcAddress(hReal, "DwmRegisterThumbnail");
    g_dwmProcs[22] = GetProcAddress(hReal, "DwmRenderGesture");
    g_dwmProcs[23] = GetProcAddress(hReal, "DwmSetDxFrameDuration");
    g_dwmProcs[24] = GetProcAddress(hReal, "DwmSetIconicLivePreviewBitmap");
    g_dwmProcs[25] = GetProcAddress(hReal, "DwmSetIconicThumbnail");
    g_dwmProcs[26] = GetProcAddress(hReal, "DwmSetPresentParameters");
    g_dwmProcs[27] = GetProcAddress(hReal, "DwmSetWindowAttribute");
    g_dwmProcs[28] = GetProcAddress(hReal, "DwmShowContact");
    g_dwmProcs[29] = GetProcAddress(hReal, "DwmTetherContact");
    g_dwmProcs[30] = GetProcAddress(hReal, "DwmTetherTextContact");
    g_dwmProcs[31] = GetProcAddress(hReal, "DwmTransitionOwnedWindow");
    g_dwmProcs[32] = GetProcAddress(hReal, "DwmUnregisterThumbnail");
    g_dwmProcs[33] = GetProcAddress(hReal, "DwmUpdateThumbnailProperties");
    g_dwmProcs[34] = GetProcAddress(hReal, "DwmpAllocateSecurityDescriptor");
    g_dwmProcs[35] = GetProcAddress(hReal, "DwmpDxGetWindowSharedSurface");
    g_dwmProcs[36] = GetProcAddress(hReal, "DwmpDxUpdateWindowSharedSurface");
    g_dwmProcs[37] = GetProcAddress(hReal, "DwmpDxgiIsThreadDesktopComposited");
    g_dwmProcs[38] = GetProcAddress(hReal, "DwmpEnableDDASupport");
    g_dwmProcs[39] = GetProcAddress(hReal, "DwmpFreeSecurityDescriptor");
    g_dwmProcs[40] = GetProcAddress(hReal, "DwmpGetColorizationParameters");
    g_dwmProcs[41] = GetProcAddress(hReal, "DwmpRenderFlick");
    g_dwmProcs[42] = GetProcAddress(hReal, "DwmpSetColorizationParameters");
    g_dwmProcs[43] = GetProcAddress(hReal, "DwmpUpdateProxyWindowForCapture");
    g_dwmProcs[44] = GetProcAddress(hReal, MAKEINTRESOURCEA(103));
    g_dwmProcs[45] = GetProcAddress(hReal, MAKEINTRESOURCEA(104));
    g_dwmProcs[46] = GetProcAddress(hReal, MAKEINTRESOURCEA(105));
    g_dwmProcs[47] = GetProcAddress(hReal, MAKEINTRESOURCEA(106));
    g_dwmProcs[48] = GetProcAddress(hReal, MAKEINTRESOURCEA(107));
    g_dwmProcs[49] = GetProcAddress(hReal, MAKEINTRESOURCEA(108));
    g_dwmProcs[50] = GetProcAddress(hReal, MAKEINTRESOURCEA(109));
    g_dwmProcs[51] = GetProcAddress(hReal, MAKEINTRESOURCEA(110));
    g_dwmProcs[52] = GetProcAddress(hReal, MAKEINTRESOURCEA(112));
    g_dwmProcs[53] = GetProcAddress(hReal, MAKEINTRESOURCEA(113));
    g_dwmProcs[54] = GetProcAddress(hReal, MAKEINTRESOURCEA(114));
    g_dwmProcs[55] = GetProcAddress(hReal, MAKEINTRESOURCEA(124));
    g_dwmProcs[56] = GetProcAddress(hReal, MAKEINTRESOURCEA(132));
    g_dwmProcs[57] = GetProcAddress(hReal, MAKEINTRESOURCEA(138));
    g_dwmProcs[58] = GetProcAddress(hReal, MAKEINTRESOURCEA(139));
    g_dwmProcs[59] = GetProcAddress(hReal, MAKEINTRESOURCEA(140));
    g_dwmProcs[60] = GetProcAddress(hReal, MAKEINTRESOURCEA(141));
    g_dwmProcs[61] = GetProcAddress(hReal, MAKEINTRESOURCEA(142));
    g_dwmProcs[62] = GetProcAddress(hReal, MAKEINTRESOURCEA(144));
    g_dwmProcs[63] = GetProcAddress(hReal, MAKEINTRESOURCEA(145));
    g_dwmProcs[64] = GetProcAddress(hReal, MAKEINTRESOURCEA(146));
    g_dwmProcs[65] = GetProcAddress(hReal, MAKEINTRESOURCEA(147));
    g_dwmProcs[66] = GetProcAddress(hReal, MAKEINTRESOURCEA(148));
    g_dwmProcs[67] = GetProcAddress(hReal, MAKEINTRESOURCEA(150));
    g_dwmProcs[68] = GetProcAddress(hReal, MAKEINTRESOURCEA(151));
    g_dwmProcs[69] = GetProcAddress(hReal, MAKEINTRESOURCEA(152));
    g_dwmProcs[70] = GetProcAddress(hReal, MAKEINTRESOURCEA(153));
    g_dwmProcs[71] = GetProcAddress(hReal, MAKEINTRESOURCEA(154));
    g_dwmProcs[72] = GetProcAddress(hReal, MAKEINTRESOURCEA(155));
    g_dwmProcs[73] = GetProcAddress(hReal, MAKEINTRESOURCEA(157));
    g_dwmProcs[74] = GetProcAddress(hReal, MAKEINTRESOURCEA(158));
    g_dwmProcs[75] = GetProcAddress(hReal, MAKEINTRESOURCEA(159));
    g_dwmProcs[76] = GetProcAddress(hReal, MAKEINTRESOURCEA(160));
    g_dwmProcs[77] = GetProcAddress(hReal, MAKEINTRESOURCEA(161));
    g_dwmProcs[78] = GetProcAddress(hReal, MAKEINTRESOURCEA(162));
    g_dwmProcs[79] = GetProcAddress(hReal, MAKEINTRESOURCEA(163));
    g_dwmProcs[80] = GetProcAddress(hReal, MAKEINTRESOURCEA(164));
    g_dwmProcs[81] = GetProcAddress(hReal, MAKEINTRESOURCEA(165));
    g_dwmProcs[82] = GetProcAddress(hReal, MAKEINTRESOURCEA(166));
    g_dwmProcs[83] = GetProcAddress(hReal, MAKEINTRESOURCEA(167));
    g_dwmProcs[84] = GetProcAddress(hReal, MAKEINTRESOURCEA(168));
    g_dwmProcs[85] = GetProcAddress(hReal, MAKEINTRESOURCEA(169));
    g_dwmProcs[86] = GetProcAddress(hReal, MAKEINTRESOURCEA(170));
    g_dwmProcs[87] = GetProcAddress(hReal, MAKEINTRESOURCEA(171));
    g_dwmProcs[88] = GetProcAddress(hReal, MAKEINTRESOURCEA(172));
    g_dwmProcs[89] = GetProcAddress(hReal, MAKEINTRESOURCEA(173));
    g_dwmProcs[90] = GetProcAddress(hReal, MAKEINTRESOURCEA(174));
    g_dwmProcs[91] = GetProcAddress(hReal, MAKEINTRESOURCEA(175));
    g_dwmProcs[92] = GetProcAddress(hReal, MAKEINTRESOURCEA(176));
    g_dwmProcs[93] = GetProcAddress(hReal, MAKEINTRESOURCEA(177));
    g_dwmProcs[94] = GetProcAddress(hReal, MAKEINTRESOURCEA(178));
    g_dwmProcs[95] = GetProcAddress(hReal, MAKEINTRESOURCEA(179));
    g_dwmProcs[96] = GetProcAddress(hReal, MAKEINTRESOURCEA(180));
    g_dwmProcs[97] = GetProcAddress(hReal, MAKEINTRESOURCEA(181));
    g_dwmProcs[98] = GetProcAddress(hReal, MAKEINTRESOURCEA(182));
    g_dwmProcs[99] = GetProcAddress(hReal, MAKEINTRESOURCEA(184));
    g_dwmProcs[100] = GetProcAddress(hReal, MAKEINTRESOURCEA(185));
    g_dwmProcs[101] = GetProcAddress(hReal, MAKEINTRESOURCEA(186));
    g_dwmProcs[102] = GetProcAddress(hReal, MAKEINTRESOURCEA(187));
}

// Only inject when the host process is steam.exe (case-insensitive).
// Never fail DllMain even if OpenSteamTool.dll is missing or blocked by AV —
// returning FALSE here aborts steamui.dll loading ("Failed to load steamui.dll").
static void OpenSteamToolLoad(HMODULE hSelf) {
    char exePath[MAX_PATH] = {};
    if (GetModuleFileNameA(NULL, exePath, MAX_PATH)) {
        const char* exeName = strrchr(exePath, '\\');
        exeName = exeName ? exeName + 1 : exePath;
        if (_stricmp(exeName, "steam.exe") != 0)
            return;
    }

    char dllPath[MAX_PATH] = {};
    if (hSelf && GetModuleFileNameA(hSelf, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            *(slash + 1) = '\0';
            if (strlen(dllPath) + strlen("OpenSteamTool.dll") + 1 < MAX_PATH) {
                strcat_s(dllPath, MAX_PATH, "OpenSteamTool.dll");
                if (GetFileAttributesA(dllPath) != INVALID_FILE_ATTRIBUTES) {
                    LoadLibraryA(dllPath);
                    return;
                }
            }
        }
    }
    LoadLibraryA("OpenSteamTool.dll");
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD dwReason, PVOID pvReserved) {
    switch (dwReason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        LoadRealDwmapi();
        OpenSteamToolLoad(hModule);
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
