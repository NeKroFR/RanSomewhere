#include "config.h"
#include "common.h"

static FILE* open_config(void) {
    FILE* file = fopen("config.ini", "r");
    if (file)
        return file;
    char path[MAX_PATH] = {0};
    DWORD len = GetModuleFileNameA(NULL, path, sizeof(path));
    if (len == 0 || len >= sizeof(path))
        return NULL;
    char* slash = strrchr(path, '\\');
    if (!slash)
        return NULL;
    slash[1] = '\0';
    if (strlen(path) + strlen("config.ini") >= sizeof(path))
        return NULL;
    strcat(path, "config.ini");
    return fopen(path, "r");
}

char* get_config_value(const char* key) {
    if (!key)
        return NULL;
    FILE* file = open_config();
    if (!file)
        return NULL;

    char line[MAX_CONFIG_LINE];
    while (fgets(line, sizeof(line), file)) {
        if (ferror(file)) {
            fclose(file);
            return NULL;
        }
        if (line[0] == '[')
            continue;
        char* eq = strchr(line, '=');
        if (eq) {
            *eq = '\0';
            char* k = line;
            char* v = eq + 1;
            while (*k == ' ' || *k == '\t') {
                k++;
            }
            char* end = k + strlen(k);
            while (end > k && (*(end - 1) == ' ' || *(end - 1) == '\t' || *(end - 1) == '\n' || *(end - 1) == '\r')) {
                *--end = '\0';
            }
            while (*v == ' ' || *v == '\t') {
                v++;
            }
            end = v + strlen(v);
            while (end > v && (*(end - 1) == ' ' || *(end - 1) == '\t' || *(end - 1) == '\n' || *(end - 1) == '\r')) {
                *--end = '\0';
            }
            if (strcmp(k, key) == 0) {
                fclose(file);
                return strdup(v); // Caller must free
            }
        }
    }
    fclose(file);
    return NULL;
}
