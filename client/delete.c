#include "delete.h"
#include "common.h"
#include <shellapi.h>

// Schedules deletion of the running binary through a temporary batch script.
int self_delete(const char *file_path) {
    if (!file_path)
        return ERR_INVALID_ARG;
    char full_path[MAX_PATH] = {0};
    DWORD full_len = GetModuleFileNameA(NULL, full_path, sizeof(full_path));
    if (full_len == 0 || full_len >= sizeof(full_path)) {
        full_len = GetFullPathNameA(file_path, sizeof(full_path), full_path, NULL);
        if (full_len == 0 || full_len >= sizeof(full_path))
            return ERR_GENERAL;
    }
    char temp_dir[MAX_PATH] = {0};
    DWORD temp_len = GetTempPathA(sizeof(temp_dir), temp_dir);
    if (temp_len == 0 || temp_len >= sizeof(temp_dir))
        return ERR_GENERAL;
    char bat_path[MAX_PATH] = {0};
    if (_snprintf_s(bat_path, sizeof(bat_path), _TRUNCATE, "%sdel_%lu.bat", temp_dir, GetCurrentProcessId()) == -1)
        return ERR_GENERAL;
    FILE *bat = fopen(bat_path, "wb");
    if (!bat)
        return ERR_FILE_OPEN;
    fprintf(bat,
            "@echo off\r\n"
            "set tries=0\r\n"
            ":loop\r\n"
            "del /f /q \"%s\" >nul 2>&1\r\n"
            "if not exist \"%s\" goto done\r\n"
            "set /a tries+=1\r\n"
            "if %%tries%% GEQ 10 goto done\r\n"
            "ping -n 2 127.0.0.1 >nul\r\n"
            "goto loop\r\n"
            ":done\r\n"
            "del /f /q \"%%~f0\" >nul 2>&1\r\n",
            full_path, full_path);
    if (fclose(bat) != 0)
        return ERR_GENERAL;
    INT_PTR result = (INT_PTR)ShellExecuteA(NULL, "open", bat_path, NULL, temp_dir, SW_HIDE);
    if (result <= 32)
        return ERR_GENERAL;
    return ERR_SUCCESS;
}
