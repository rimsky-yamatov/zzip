#include <stdlib.h>

#include "zzip.h"

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>

int main(void) {
    int argc = 0;
    SetConsoleOutputCP(CP_UTF8);
    wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!w) return ZZ_E_GENERAL;
    char **argv = (char **)calloc((size_t)argc + 1, sizeof *argv);
    if (!argv) return ZZ_E_RESOURCE;
    for (int i = 0; i < argc; i++) {
        int n = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
        argv[i] = (char *)malloc((size_t)n);
        if (!argv[i]) return ZZ_E_RESOURCE;
        WideCharToMultiByte(CP_UTF8, 0, w[i], -1, argv[i], n, NULL, NULL);
    }
    int rc = zz_cli_main(argc, argv);
    LocalFree(w);
    return rc;
}
#else
int main(int argc, char **argv) { return zz_cli_main(argc, argv); }
#endif
