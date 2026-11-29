#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#ifdef _WIN32
#include <conio.h>
#include <windows.h>
#include <bcrypt.h>
#else
#include <termios.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

#define PASSWORD_HASH_ITERATIONS 600000
#define PASSWORD_SALT_BYTES 16
#define PASSWORD_HASH_BYTES 32
#define PASSWORD_HASH_PREFIX "pbkdf2_sha256$"

struct User {
    int id;
    char role[20];
    char name[50];
    char email[60];
    char password[128];
    int securityQuestionId;
    char securityAnswer[64];
};

struct Book {
    int id;
    char title[50];
    char author[50];
    char category[30];
    int copies;
};

struct Loan {
    int id;
    int memberId;
    int bookId;
    time_t issueDate;
    time_t dueDate;
    time_t returnDate;
    double fine;
    char status[12];
    int finePaid;
    int renewCount;
};

struct Reservation {
    int id;
    int memberId;
    int bookId;
    time_t reservedDate;
    char status[12];
};

struct Recommendation {
    int id;
    int teacherId;
    char title[80];
    char author[80];
    char reason[160];
};

struct User users[100];
struct Book books[100];
struct Loan loans[1000];
struct Reservation reservations[500];
struct Recommendation recommendations[500];
int userCount = 0;
int bookCount = 0;
int loanCount = 0;
int reservationCount = 0;
int recommendationCount = 0;

int studentLimit = 3;
int teacherLimit = 5;
int studentDays = 14;
int teacherDays = 30;
double finePerDay = 5.0;
int lowStockThreshold = 2;

void logAudit(const char action[], int userId, const char details[]);

static int derivePasswordHash(const char password[],
                              const unsigned char salt[PASSWORD_SALT_BYTES],
                              unsigned char hash[PASSWORD_HASH_BYTES]) {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG);

    if (!BCRYPT_SUCCESS(status)) {
        return 0;
    }
    status = BCryptDeriveKeyPBKDF2(
        algorithm, (PUCHAR)password, (ULONG)strlen(password),
        (PUCHAR)salt, PASSWORD_SALT_BYTES, PASSWORD_HASH_ITERATIONS,
        hash, PASSWORD_HASH_BYTES, 0);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return BCRYPT_SUCCESS(status);
#else
    return PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt,
                             PASSWORD_SALT_BYTES, PASSWORD_HASH_ITERATIONS,
                             EVP_sha256(), PASSWORD_HASH_BYTES, hash) == 1;
#endif
}

static int hashPassword(const char password[], char output[], size_t size) {
    static const char hex[] = "0123456789abcdef";
    unsigned char salt[PASSWORD_SALT_BYTES];
    unsigned char hash[PASSWORD_HASH_BYTES];
    char prefix[40];
    size_t prefixLength;
    size_t i;
    int prefixSize;

    prefixSize = snprintf(prefix, sizeof(prefix), "%s%d$",
                          PASSWORD_HASH_PREFIX, PASSWORD_HASH_ITERATIONS);
    if (prefixSize < 0 || (size_t)prefixSize >= sizeof(prefix)) {
        return 0;
    }
    prefixLength = (size_t)prefixSize;
    if (prefixLength + PASSWORD_SALT_BYTES * 2 + 1 +
        PASSWORD_HASH_BYTES * 2 + 1 > size) {
        return 0;
    }

#ifdef _WIN32
    if (!BCRYPT_SUCCESS(BCryptGenRandom(
            NULL, salt, sizeof(salt), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return 0;
    }
#else
    if (RAND_bytes(salt, sizeof(salt)) != 1) {
        return 0;
    }
#endif
    if (!derivePasswordHash(password, salt, hash)) {
        return 0;
    }

    memcpy(output, prefix, prefixLength);
    for (i = 0; i < sizeof(salt); i++) {
        output[prefixLength + i * 2] = hex[salt[i] >> 4];
        output[prefixLength + i * 2 + 1] = hex[salt[i] & 0x0f];
    }
    output[prefixLength + sizeof(salt) * 2] = '$';
    for (i = 0; i < sizeof(hash); i++) {
        size_t offset = prefixLength + sizeof(salt) * 2 + 1 + i * 2;
        output[offset] = hex[hash[i] >> 4];
        output[offset + 1] = hex[hash[i] & 0x0f];
    }
    output[prefixLength + sizeof(salt) * 2 + 1 + sizeof(hash) * 2] = '\0';
    return 1;
}

static int hexValue(char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

static int verifyPasswordHash(const char stored[], const char password[]) {
    unsigned char salt[PASSWORD_SALT_BYTES];
    unsigned char expectedHash[PASSWORD_HASH_BYTES];
    unsigned char actualHash[PASSWORD_HASH_BYTES];
    char prefix[40];
    size_t prefixLength;
    size_t expectedLength;
    size_t i;
    unsigned char difference = 0;
    int prefixSize;
    const char *saltText;
    const char *hashText;

    prefixSize = snprintf(prefix, sizeof(prefix), "%s%d$",
                          PASSWORD_HASH_PREFIX, PASSWORD_HASH_ITERATIONS);
    if (prefixSize < 0 || (size_t)prefixSize >= sizeof(prefix)) {
        return 0;
    }
    prefixLength = (size_t)prefixSize;
    expectedLength = prefixLength + PASSWORD_SALT_BYTES * 2 + 1 +
                     PASSWORD_HASH_BYTES * 2;
    if (strlen(stored) != expectedLength ||
        strncmp(stored, prefix, prefixLength) != 0) {
        return 0;
    }

    saltText = stored + prefixLength;
    if (saltText[PASSWORD_SALT_BYTES * 2] != '$') {
        return 0;
    }
    hashText = saltText + PASSWORD_SALT_BYTES * 2 + 1;
    for (i = 0; i < sizeof(salt); i++) {
        int high = hexValue(saltText[i * 2]);
        int low = hexValue(saltText[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        salt[i] = (unsigned char)((high << 4) | low);
    }
    for (i = 0; i < sizeof(expectedHash); i++) {
        int high = hexValue(hashText[i * 2]);
        int low = hexValue(hashText[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        expectedHash[i] = (unsigned char)((high << 4) | low);
    }
    if (!derivePasswordHash(password, salt, actualHash)) {
        return 0;
    }
    for (i = 0; i < sizeof(expectedHash); i++) {
        difference |= expectedHash[i] ^ actualHash[i];
    }
    return difference == 0;
}

static int passwordMatches(const char stored[], const char provided[]) {
    if (strncmp(stored, PASSWORD_HASH_PREFIX,
                sizeof(PASSWORD_HASH_PREFIX) - 1) == 0) {
        return verifyPasswordHash(stored, provided);
    }
    return strcmp(stored, provided) == 0;
}

int readPassword(const char prompt[], char password[], size_t size) {
    char showOption;
    int character;
    int overflow = 0;
    size_t length = 0;
#ifndef _WIN32
    struct termios originalMode;
    struct termios inputMode;
    int terminalInput = isatty(STDIN_FILENO);
#endif

    printf("Show password while typing? (y/N): ");
    if (scanf(" %c", &showOption) != 1) {
        return 0;
    }
    while ((character = getchar()) != '\n' && character != EOF) {
    }
    showOption = tolower((unsigned char)showOption) == 'y' ? 'y' : 'n';

#ifndef _WIN32
    if (terminalInput) {
        if (tcgetattr(STDIN_FILENO, &originalMode) != 0) {
            printf("Could not configure password input.\n");
            return 0;
        }
        inputMode = originalMode;
        inputMode.c_lflag &= (tcflag_t)~(ICANON | ECHO);
        inputMode.c_cc[VMIN] = 1;
        inputMode.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &inputMode) != 0) {
            printf("Could not configure password input.\n");
            return 0;
        }
    }
#endif

    printf("%s", prompt);
    fflush(stdout);
    for (;;) {
#ifdef _WIN32
        character = _getch();
        if (character == 0 || character == 224) {
            (void)_getch();
            continue;
        }
#else
        character = getchar();
#endif
        if (character == '\r' || character == '\n' || character == EOF) {
            break;
        }
        if (character == '\b' || character == 127) {
            if (length > 0) {
                length--;
                printf("\b \b");
                fflush(stdout);
            }
            continue;
        }
        if (length + 1 < size) {
            password[length++] = (char)character;
            putchar(showOption == 'y' ? character : '*');
            fflush(stdout);
        } else {
            overflow = 1;
        }
    }

#ifndef _WIN32
    if (terminalInput &&
        tcsetattr(STDIN_FILENO, TCSANOW, &originalMode) != 0) {
        password[0] = '\0';
        printf("\nCould not restore terminal settings.\n");
        return 0;
    }
#endif
    printf("\n");
    if (character == EOF || overflow) {
        password[0] = '\0';
        if (overflow) {
            printf("Password exceeds the maximum length.\n");
        }
        return 0;
    }
    password[length] = '\0';
    return 1;
}

int isStrongPassword(const char password[]) {
    int hasUpper = 0;
    int hasLower = 0;
    int hasDigit = 0;
    int hasSpecial = 0;
    int i;

    if (strlen(password) < 8) {
        return 0;
    }

    for (i = 0; password[i] != '\0'; i++) {
        unsigned char character = (unsigned char)password[i];
        if (isupper(character)) hasUpper = 1;
        if (islower(character)) hasLower = 1;
        if (isdigit(character)) hasDigit = 1;
        if (ispunct(character)) hasSpecial = 1;
    }

    return hasUpper && hasLower && hasDigit && hasSpecial;
}

const char *getSecurityQuestion(int questionId) {
    static const char *questions[] = {
        "What was the name of your first pet?",
        "What was the name of your first school?",
        "In what city were you born?",
        "What is your mother's maiden name?",
        "What was your childhood nickname?",
        "Who was your favorite teacher?"
    };

    if (questionId < 1 || questionId > 6) {
        return NULL;
    }
    return questions[questionId - 1];
}

void printSecurityQuestions(void) {
    int i;

    for (i = 1; i <= 6; i++) {
        printf("%d. %s\n", i, getSecurityQuestion(i));
    }
}

int setSecurityQuestion(int *questionId, char answer[]) {
    char input[64];
    int choice;
    int i;

    printf("\nChoose a security question:\n");
    printSecurityQuestions();
    printf("Enter choice: ");
    if (scanf("%d", &choice) != 1 || getSecurityQuestion(choice) == NULL) {
        printf("Invalid security question.\n");
        return 0;
    }

    printf("Answer (one word, no spaces): ");
    if (scanf("%63s", input) != 1) {
        printf("Could not read security answer.\n");
        return 0;
    }

    for (i = 0; input[i] != '\0'; i++) {
        answer[i] = (char)tolower((unsigned char)input[i]);
    }
    answer[i] = '\0';
    *questionId = choice;
    return 1;
}

int securityAnswersMatch(const char stored[], const char provided[]) {
    int i;

    for (i = 0; stored[i] != '\0' && provided[i] != '\0'; i++) {
        if (tolower((unsigned char)stored[i]) !=
            tolower((unsigned char)provided[i])) {
            return 0;
        }
    }
    return stored[i] == '\0' && provided[i] == '\0';
}

static int parseCsvFields(const char *line, char fields[7][128]) {
    const char *cursor = line;
    int fieldCount;

    for (fieldCount = 0; fieldCount < 7; fieldCount++) {
        size_t length = 0;
        int quoted = *cursor == '"';
        int closed = !quoted;

        if (quoted) cursor++;
        while (*cursor != '\0') {
            if (quoted && *cursor == '"') {
                if (cursor[1] == '"') {
                    if (length >= sizeof(fields[fieldCount]) - 1) return 0;
                    fields[fieldCount][length++] = '"';
                    cursor += 2;
                    continue;
                }
                cursor++;
                closed = 1;
                break;
            }
            if (!quoted &&
                (*cursor == ',' || *cursor == '\r' || *cursor == '\n')) {
                break;
            }
            if (!quoted && *cursor == '"') return 0;
            if (length >= sizeof(fields[fieldCount]) - 1) return 0;
            fields[fieldCount][length++] = *cursor++;
        }
        if (!closed) return 0;
        fields[fieldCount][length] = '\0';

        if (quoted && *cursor != ',' && *cursor != '\r' &&
            *cursor != '\n' && *cursor != '\0') {
            return 0;
        }
        if (*cursor != ',') {
            while (*cursor == '\r' || *cursor == '\n') cursor++;
            return *cursor == '\0' ? fieldCount + 1 : 0;
        }
        cursor++;
    }
    return 0;
}

static int writeCsvField(FILE *file, const char *value) {
    const char *character;
    int quote = strpbrk(value, ",\"\r\n") != NULL;

    if (quote && fputc('"', file) == EOF) return 0;
    for (character = value; *character != '\0'; character++) {
        if (*character == '"' && fputc('"', file) == EOF) return 0;
        if (fputc(*character, file) == EOF) return 0;
    }
    return !quote || fputc('"', file) != EOF;
}

int saveUsers(void);

int loadUsers(void) {
    FILE *file = fopen("users.csv", "r");
    char fields[7][128];
    char line[1024];
    int migrated = 0;

    userCount = 0;
    if (file == NULL) {
        return 1;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        int fieldCount = parseCsvFields(line, fields);
        char *end;
        long id;
        long questionId = 0;

        if (fieldCount == 7 && strcmp(fields[0], "id") == 0) {
            continue;
        }
        if ((fieldCount != 5 && fieldCount != 7) || userCount >= 100 ||
            strlen(fields[1]) >= sizeof(users[0].name) ||
            strlen(fields[2]) >= sizeof(users[0].email) ||
            strlen(fields[3]) >= sizeof(users[0].password) ||
            strlen(fields[4]) >= sizeof(users[0].role) ||
            (fieldCount == 7 &&
             strlen(fields[6]) >= sizeof(users[0].securityAnswer))) {
            continue;
        }
        id = strtol(fields[0], &end, 10);
        if (*fields[0] == '\0' || *end != '\0' || id < 0 || id > 100) {
            continue;
        }
        if (fieldCount == 7) {
            questionId = strtol(fields[5], &end, 10);
            if (*fields[5] == '\0' || *end != '\0' || questionId < 0 ||
                questionId > 6) {
                continue;
            }
        }

        users[userCount].id = (int)id;
        strcpy(users[userCount].name, fields[1]);
        strcpy(users[userCount].email, fields[2]);
        if (strncmp(fields[3], PASSWORD_HASH_PREFIX,
                    sizeof(PASSWORD_HASH_PREFIX) - 1) == 0) {
            strcpy(users[userCount].password, fields[3]);
        } else {
            if (!hashPassword(fields[3], users[userCount].password,
                              sizeof(users[userCount].password))) {
                printf("Could not secure the stored password for %s.\n",
                       fields[2]);
                fclose(file);
                userCount = 0;
                return 0;
            }
            migrated = 1;
        }
        strcpy(users[userCount].role, fields[4]);
        users[userCount].securityQuestionId = (int)questionId;
        if (fieldCount == 7 && strcmp(fields[6], "-") != 0) {
            strcpy(users[userCount].securityAnswer, fields[6]);
        } else {
            users[userCount].securityAnswer[0] = '\0';
        }
        userCount++;
    }
    fclose(file);
    if (migrated) {
        saveUsers();
    }
    return 1;
}

int saveUsers(void) {
    FILE *file = fopen("users.csv.tmp", "w");
    int i;

    if (file == NULL) {
        printf("Cannot open users.csv.tmp\n");
        return 0;
    }
    if (fprintf(file, "id,name,email,password,role,securityQuestionId,securityAnswer\n") < 0) {
        printf("Cannot write users.csv\n");
        fclose(file);
        remove("users.csv.tmp");
        return 0;
    }

    for (i = 0; i < userCount; i++) {
        if (fprintf(file, "%d,", users[i].id) < 0 ||
            !writeCsvField(file, users[i].name) || fputc(',', file) == EOF ||
            !writeCsvField(file, users[i].email) || fputc(',', file) == EOF ||
            !writeCsvField(file, users[i].password) || fputc(',', file) == EOF ||
            !writeCsvField(file, users[i].role) ||
            fprintf(file, ",%d,", users[i].securityQuestionId) < 0 ||
            !writeCsvField(file, users[i].securityAnswer[0] != '\0' ?
                           users[i].securityAnswer : "-") ||
            fputc('\n', file) == EOF) {
            printf("Cannot write users.csv\n");
            fclose(file);
            remove("users.csv.tmp");
            return 0;
        }
    }
    if (fclose(file) != 0) {
        remove("users.csv.tmp");
        printf("Could not finalize users.csv\n");
        return 0;
    }
    remove("users.csv");
    if (rename("users.csv.tmp", "users.csv") != 0) {
        printf("Could not replace users.csv\n");
        return 0;
    }
    return 1;
}

void loadBooks(void) {
    FILE *file = fopen("books.txt", "r");
    int id;
    char title[50];
    char author[50];
    char category[30];
    int copies;

    bookCount = 0;
    if (file == NULL) {
        return;
    }

    while (fscanf(file, "%d %49s %49s %29s %d",
                  &id, title, author, category, &copies) == 5) {
        books[bookCount].id = id;
        strcpy(books[bookCount].title, title);
        strcpy(books[bookCount].author, author);
        strcpy(books[bookCount].category, category);
        books[bookCount].copies = copies;
        bookCount++;
        if (bookCount >= 100) {
            break;
        }
    }
    fclose(file);
}

int saveBooks(void) {
    FILE *file = fopen("books.txt.tmp", "w");
    int i;

    if (file == NULL) {
        printf("Cannot open books.txt.tmp\n");
        return 0;
    }

    for (i = 0; i < bookCount; i++) {
        fprintf(file, "%d %s %s %s %d\n",
                books[i].id, books[i].title, books[i].author,
                books[i].category, books[i].copies);
    }
    if (fclose(file) != 0) {
        remove("books.txt.tmp");
        printf("Could not finalize books.txt\n");
        return 0;
    }
    remove("books.txt");
    if (rename("books.txt.tmp", "books.txt") != 0) {
        printf("Could not replace books.txt\n");
        return 0;
    }
    return 1;
}

void createAdmin(void) {
    int i;
    int found = 0;

    if (!loadUsers()) {
        return;
    }
    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].email, "admin@diu.edu.bd") == 0) {
            found = 1;
        }
    }

    if (found == 0) {
        char passwordHash[sizeof(users[0].password)];

        if (!hashPassword("Admin@123", passwordHash, sizeof(passwordHash))) {
            printf("Could not secure the default admin password.\n");
            return;
        }
        users[userCount].id = 1;
        strcpy(users[userCount].name, "Admin");
        strcpy(users[userCount].email, "admin@diu.edu.bd");
        strcpy(users[userCount].password, passwordHash);
        strcpy(users[userCount].role, "Admin");
        users[userCount].securityQuestionId = 0;
        users[userCount].securityAnswer[0] = '\0';
        userCount++;
        saveUsers();
    }
}

int findUser(char email[]) {
    int i;

    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].email, email) == 0) {
            return i;
        }
    }
    return -1;
}

int validEmail(char email[]) {
    int length = strlen(email);
    int domainLength = strlen("@diu.edu.bd");

    if (length <= domainLength) {
        return 0;
    }

    if (strcmp(email + length - domainLength, "@diu.edu.bd") == 0) {
        return 1;
    }
    return 0;
}

static int nextUserId(void);

static void formatDate(time_t value, char output[], size_t size) {
    struct tm *parts = localtime(&value);
    if (parts == NULL) {
        snprintf(output, size, "unknown");
        return;
    }
    strftime(output, size, "%Y-%m-%d", parts);
}

static void loadRules(void) {
    FILE *file = fopen("rules.txt", "r");
    char key[32];
    int integerValue;
    double doubleValue;

    if (file == NULL) {
        return;
    }
    while (fscanf(file, "%31[^=]=%lf\n", key, &doubleValue) == 2) {
        integerValue = (int)doubleValue;
        if (strcmp(key, "studentLimit") == 0 && integerValue >= 0) {
            studentLimit = integerValue;
        } else if (strcmp(key, "teacherLimit") == 0 && integerValue >= 0) {
            teacherLimit = integerValue;
        } else if (strcmp(key, "studentDays") == 0 && integerValue > 0) {
            studentDays = integerValue;
        } else if (strcmp(key, "teacherDays") == 0 && integerValue > 0) {
            teacherDays = integerValue;
        } else if (strcmp(key, "finePerDay") == 0 && doubleValue >= 0.0) {
            finePerDay = doubleValue;
        } else if (strcmp(key, "lowStockThreshold") == 0 &&
                   integerValue >= 0) {
            lowStockThreshold = integerValue;
        }
    }
    fclose(file);
}

static int saveRules(void) {
    FILE *file = fopen("rules.txt.tmp", "w");
    if (file == NULL) {
        printf("Cannot open rules.txt.tmp for writing.\n");
        return 0;
    }
    if (fprintf(file, "studentLimit=%d\nteacherLimit=%d\n"
                      "studentDays=%d\nteacherDays=%d\nfinePerDay=%.2f\n"
                      "lowStockThreshold=%d\n",
                studentLimit, teacherLimit, studentDays, teacherDays,
                finePerDay, lowStockThreshold) < 0) {
        fclose(file);
        remove("rules.txt.tmp");
        printf("Could not write borrowing rules.\n");
        return 0;
    }
    if (fclose(file) != 0) {
        remove("rules.txt.tmp");
        printf("Could not finalize borrowing rules.\n");
        return 0;
    }
    remove("rules.txt");
    if (rename("rules.txt.tmp", "rules.txt") != 0) {
        printf("Could not replace rules.txt.\n");
        return 0;
    }
    return 1;
}

static int findUserById(int id) {
    int i;
    for (i = 0; i < userCount; i++) {
        if (users[i].id == id) {
            return i;
        }
    }
    return -1;
}

static int findBookById(int id) {
    int i;
    for (i = 0; i < bookCount; i++) {
        if (books[i].id == id) {
            return i;
        }
    }
    return -1;
}

static int loadLoans(void) {
    FILE *file = fopen("loans.txt", "r");
    char line[256];
    loanCount = 0;

    if (file == NULL) {
        return 1;
    }
    while (loanCount < 1000 && fgets(line, sizeof(line), file) != NULL) {
        long long issueValue = 0;
        long long dueValue = 0;
        long long returnValue = 0;
        char status[12] = "";
        int paid = 1;
        int renewCount = 0;
        int fields = sscanf(line,
            "%d,%d,%d,%lld,%lld,%lld,%lf,%11[^,],%d,%d",
            &loans[loanCount].id, &loans[loanCount].memberId,
            &loans[loanCount].bookId, &issueValue, &dueValue,
            &returnValue, &loans[loanCount].fine, status,
            &paid, &renewCount);
        if (fields != 10) {
            fields = sscanf(line,
                "%d,%d,%d,%lld,%lld,%lld,%lf,%11[^,],%d",
                &loans[loanCount].id, &loans[loanCount].memberId,
                &loans[loanCount].bookId, &issueValue, &dueValue,
                &returnValue, &loans[loanCount].fine, status, &paid);
            renewCount = 0;
        }
        if (fields != 9 && fields != 10) continue;
        loans[loanCount].issueDate = (time_t)issueValue;
        loans[loanCount].dueDate = (time_t)dueValue;
        loans[loanCount].returnDate = (time_t)returnValue;
        strncpy(loans[loanCount].status, status,
                sizeof(loans[loanCount].status) - 1);
        loans[loanCount].status[sizeof(loans[loanCount].status) - 1] = '\0';
        loans[loanCount].finePaid = paid;
        loans[loanCount].renewCount = renewCount;
        loanCount++;
    }
    fclose(file);
    return 1;
}

static int saveLoans(void) {
    FILE *file = fopen("loans.txt.tmp", "w");
    int i;

    if (file == NULL) {
        printf("Cannot open loans.txt.tmp for writing.\n");
        return 0;
    }
    for (i = 0; i < loanCount; i++) {
        if (fprintf(file, "%d,%d,%d,%lld,%lld,%lld,%.2f,%s,%d,%d\n",
                    loans[i].id, loans[i].memberId, loans[i].bookId,
                    (long long)loans[i].issueDate,
                    (long long)loans[i].dueDate,
                    (long long)loans[i].returnDate,
                    loans[i].fine, loans[i].status,
                    loans[i].finePaid, loans[i].renewCount) < 0) {
            fclose(file);
            remove("loans.txt.tmp");
            printf("Could not write loans.txt.\n");
            return 0;
        }
    }
    if (fclose(file) != 0) {
        remove("loans.txt.tmp");
        printf("Could not finalize loans.txt.\n");
        return 0;
    }
    remove("loans.txt");
    if (rename("loans.txt.tmp", "loans.txt") != 0) {
        printf("Could not replace loans.txt.\n");
        return 0;
    }
    return 1;
}

static void logTransaction(const char action[], int memberId, int bookId,
                           time_t issueDate, time_t dueDate,
                           time_t returnDate, double fine) {
    FILE *file = fopen("transactions.txt", "a");
    char issueText[11];
    char dueText[11];
    char returnText[11];

    if (file == NULL) {
        printf("Warning: could not open transactions.txt.\n");
        return;
    }
    formatDate(issueDate, issueText, sizeof(issueText));
    formatDate(dueDate, dueText, sizeof(dueText));
    formatDate(returnDate, returnText, sizeof(returnText));
    fprintf(file, "%s,member=%d,book=%d,issue=%s,due=%s,return=%s,fine=%.2f\n",
            action, memberId, bookId, issueText, dueText, returnText, fine);
    fclose(file);
}

static int nextLoanId(void) {
    int i;
    int maximum = 0;
    for (i = 0; i < loanCount; i++) {
        if (loans[i].id > maximum) maximum = loans[i].id;
    }
    return maximum + 1;
}

static int activeBookCount(int memberId) {
    int i;
    int count = 0;
    for (i = 0; i < loanCount; i++) {
        if (loans[i].memberId == memberId &&
            strcmp(loans[i].status, "ISSUED") == 0) {
            count++;
        }
    }
    return count;
}

static int hasBlockingIssue(int memberId) {
    int i;
    time_t now = time(NULL);
    for (i = 0; i < loanCount; i++) {
        if (loans[i].memberId != memberId) continue;
        if (strcmp(loans[i].status, "ISSUED") == 0 &&
            loans[i].dueDate < now) {
            return 1;
        }
        if (loans[i].fine > 0.0 && loans[i].finePaid == 0) {
            return 1;
        }
    }
    return 0;
}

static int nextUserId(void) {
    int i;
    int maximum = 0;
    for (i = 0; i < userCount; i++) {
        if (users[i].id > maximum) maximum = users[i].id;
    }
    return maximum + 1;
}

void createMember(void) {
    char password[64];
    char confirm[64];
    int roleChoice;

    if (!loadUsers()) return;
    if (userCount >= 100) {
        printf("User limit reached.\n");
        return;
    }

    printf("\n===== CREATE MEMBER =====\n");
    printf("Name (no spaces): ");
    if (scanf(" %49s", users[userCount].name) != 1) {
        printf("Could not read name.\n");
        return;
    }
    printf("DIU email: ");
    if (scanf(" %59s", users[userCount].email) != 1 ||
        !validEmail(users[userCount].email)) {
        printf("Invalid DIU email.\n");
        return;
    }
    if (findUser(users[userCount].email) != -1) {
        printf("Email already exists.\n");
        return;
    }
    printf("Role 1-Librarian 2-Student 3-Teacher: ");
    if (scanf("%d", &roleChoice) != 1) {
        printf("Invalid role.\n");
        return;
    }
    if (roleChoice == 1) strcpy(users[userCount].role, "Librarian");
    else if (roleChoice == 2) strcpy(users[userCount].role, "Student");
    else if (roleChoice == 3) strcpy(users[userCount].role, "Teacher");
    else {
        printf("Invalid role.\n");
        return;
    }

    if (!readPassword("Password: ", password, sizeof(password)) ||
        !isStrongPassword(password)) {
        printf("Weak password. Try a stronger password.\n");
        return;
    }
    if (!readPassword("Confirm password: ", confirm, sizeof(confirm)) ||
        strcmp(password, confirm) != 0) {
        printf("Passwords do not match.\n");
        return;
    }
    if (!hashPassword(password, users[userCount].password,
                      sizeof(users[userCount].password))) {
        printf("Could not secure the password.\n");
        return;
    }
    if (!setSecurityQuestion(&users[userCount].securityQuestionId,
                             users[userCount].securityAnswer)) {
        return;
    }
    users[userCount].id = nextUserId();
    userCount++;
    saveUsers();
    logAudit("ADD", users[userCount - 1].id, "member account created");
    printf("Account created. Unique ID: %d\n", users[userCount - 1].id);
}

void updateMember(void) {
    char password[64];
    char confirm[64];
    int id;
    int roleChoice;
    int index;

    if (!loadUsers()) return;
    printf("Account ID: ");
    if (scanf("%d", &id) != 1) {
        printf("Invalid account ID.\n");
        return;
    }
    index = findUserById(id);
    if (index < 0) {
        printf("Account not found.\n");
        return;
    }
    if (strcmp(users[index].role, "Admin") == 0) {
        printf("The Admin account cannot be changed.\n");
        return;
    }

    printf("New name (no spaces): ");
    if (scanf(" %49s", users[index].name) != 1) {
        printf("Could not read name.\n");
        return;
    }
    printf("New role 1-Librarian 2-Student 3-Teacher: ");
    if (scanf("%d", &roleChoice) != 1) {
        printf("Invalid role.\n");
        return;
    }
    if (roleChoice == 1) strcpy(users[index].role, "Librarian");
    else if (roleChoice == 2) strcpy(users[index].role, "Student");
    else if (roleChoice == 3) strcpy(users[index].role, "Teacher");
    else {
        printf("Invalid role.\n");
        return;
    }

    if (!readPassword("New password: ", password, sizeof(password)) ||
        !isStrongPassword(password)) {
        printf("Weak password. Try a stronger password.\n");
        return;
    }
    if (!readPassword("Confirm new password: ", confirm, sizeof(confirm)) ||
        strcmp(password, confirm) != 0) {
        printf("Passwords do not match.\n");
        return;
    }
    if (!hashPassword(password, users[index].password,
                      sizeof(users[index].password))) {
        printf("Could not secure the password.\n");
        return;
    }
    if (!setSecurityQuestion(&users[index].securityQuestionId,
                             users[index].securityAnswer)) {
        return;
    }
    saveUsers();
    logAudit("UPDATE", id, "member account updated");
    printf("Account updated.\n");
}

void deleteMember(void) {
    int id;
    int index;
    int i;

    if (!loadUsers()) return;
    printf("Account ID: ");
    if (scanf("%d", &id) != 1) {
        printf("Invalid account ID.\n");
        return;
    }
    index = findUserById(id);
    if (index < 0) {
        printf("Account not found.\n");
        return;
    }
    if (strcmp(users[index].role, "Admin") == 0) {
        printf("The Admin account cannot be deleted.\n");
        return;
    }
    loadLoans();
    if (activeBookCount(id) > 0) {
        printf("Cannot delete: member has issued books.\n");
        return;
    }

    for (i = index; i < userCount - 1; i++) {
        users[i] = users[i + 1];
    }
    userCount--;
    saveUsers();
    logAudit("DELETE", id, "member account deleted");
    printf("Account deleted.\n");
}

void configureRules(void) {
    int studentCount;
    int teacherCount;
    int studentPeriod;
    int teacherPeriod;
    int stockThreshold;
    double dailyFine;

    printf("Student borrowing limit (1-100): ");
    if (scanf("%d", &studentCount) != 1 || studentCount < 1 ||
        studentCount > 100) {
        printf("Invalid student limit.\n");
        return;
    }
    printf("Teacher borrowing limit (1-100): ");
    if (scanf("%d", &teacherCount) != 1 || teacherCount < 1 ||
        teacherCount > 100) {
        printf("Invalid teacher limit.\n");
        return;
    }
    printf("Student loan period in days (1-365): ");
    if (scanf("%d", &studentPeriod) != 1 || studentPeriod < 1 ||
        studentPeriod > 365) {
        printf("Invalid student loan period.\n");
        return;
    }
    printf("Teacher loan period in days (1-365): ");
    if (scanf("%d", &teacherPeriod) != 1 || teacherPeriod < 1 ||
        teacherPeriod > 365) {
        printf("Invalid teacher loan period.\n");
        return;
    }
    printf("Fine per late day: ");
    if (scanf("%lf", &dailyFine) != 1 || dailyFine < 0.0) {
        printf("Invalid fine amount.\n");
        return;
    }
    printf("Low stock threshold (0-100): ");
    if (scanf("%d", &stockThreshold) != 1 ||
        stockThreshold < 0 || stockThreshold > 100) {
        printf("Invalid low stock threshold.\n");
        return;
    }

    studentLimit = studentCount;
    teacherLimit = teacherCount;
    studentDays = studentPeriod;
    teacherDays = teacherPeriod;
    finePerDay = dailyFine;
    lowStockThreshold = stockThreshold;
    if (saveRules()) {
        printf("Borrowing and fine rules updated.\n");
    }
}

void viewRules(void) {
    loadRules();
    printf("\n===== BORROWING RULES =====\n");
    printf("Student limit: %d book(s), %d day(s)\n",
           studentLimit, studentDays);
    printf("Teacher limit: %d book(s), %d day(s)\n",
           teacherLimit, teacherDays);
    printf("Fine per late day: %.2f\n", finePerDay);
}

void issueBook(void) {
    int memberId;
    int bookId;
    int memberIndex;
    int bookIndex;
    int limit;
    int days;
    time_t now;

    if (!loadUsers()) return;
    loadBooks();
    loadLoans();
    printf("Member ID: ");
    if (scanf("%d", &memberId) != 1) {
        printf("Invalid member ID.\n");
        return;
    }
    memberIndex = findUserById(memberId);
    if (memberIndex < 0) {
        printf("Rejected: member ID is not registered.\n");
        return;
    }
    if (strcmp(users[memberIndex].role, "Student") != 0 &&
        strcmp(users[memberIndex].role, "Teacher") != 0) {
        printf("Rejected: only registered Students and Teachers may borrow.\n");
        return;
    }

    printf("Book ID: ");
    if (scanf("%d", &bookId) != 1) {
        printf("Invalid book ID.\n");
        return;
    }
    bookIndex = findBookById(bookId);
    if (bookIndex < 0) {
        printf("Rejected: book ID not found.\n");
        return;
    }
    if (books[bookIndex].copies <= 0) {
        printf("Rejected: no copies currently available.\n");
        return;
    }
    if (hasBlockingIssue(memberId)) {
        printf("Rejected: member has an overdue book or unpaid fine.\n");
        return;
    }

    limit = strcmp(users[memberIndex].role, "Teacher") == 0
                ? teacherLimit : studentLimit;
    if (activeBookCount(memberId) >= limit) {
        printf("Rejected: borrowing limit of %d book(s) reached.\n", limit);
        return;
    }
    if (loanCount >= 1000) {
        printf("Rejected: transaction history limit reached.\n");
        return;
    }

    days = strcmp(users[memberIndex].role, "Teacher") == 0
               ? teacherDays : studentDays;
    now = time(NULL);
    loans[loanCount].id = nextLoanId();
    loans[loanCount].memberId = memberId;
    loans[loanCount].bookId = bookId;
    loans[loanCount].issueDate = now;
    loans[loanCount].dueDate = now + (time_t)days * 24 * 60 * 60;
    loans[loanCount].returnDate = (time_t)0;
    loans[loanCount].fine = 0.0;
    strcpy(loans[loanCount].status, "ISSUED");
    loans[loanCount].finePaid = 1;
    loans[loanCount].renewCount = 0;
    loanCount++;

    books[bookIndex].copies--;
    if (!saveLoans() || !saveBooks()) {
        loanCount--;
        books[bookIndex].copies++;
        printf("Rejected: could not safely persist issue transaction.\n");
        return;
    }
    logTransaction("ISSUE", memberId, bookId, now,
                    now + (time_t)days * 24 * 60 * 60, 0, 0.0);
    logAudit("ISSUE", memberId, "book issued");
    printf("Book issued successfully.\n");
    printf("Issue date: ");
    {
        char issueText[11];
        char dueText[11];
        formatDate(now, issueText, sizeof(issueText));
        formatDate(now + (time_t)days * 24 * 60 * 60,
                   dueText, sizeof(dueText));
        printf("%s\nDue date: %s\n", issueText, dueText);
    }
}

void returnBook(void) {
    int memberId;
    int bookId;
    int loanIndex = -1;
    int bookIndex;
    int i;
    char collect;
    time_t now = time(NULL);
    time_t lateSeconds;
    int lateDays;
    double fine;

    loadLoans();
    loadBooks();
    printf("Member ID: ");
    if (scanf("%d", &memberId) != 1) {
        printf("Invalid member ID.\n");
        return;
    }
    printf("Book ID: ");
    if (scanf("%d", &bookId) != 1) {
        printf("Invalid book ID.\n");
        return;
    }

    for (i = 0; i < loanCount; i++) {
        if (loans[i].memberId == memberId &&
            loans[i].bookId == bookId &&
            strcmp(loans[i].status, "ISSUED") == 0) {
            loanIndex = i;
            break;
        }
    }
    if (loanIndex < 0) {
        printf("Rejected: no issued loan matches that member and book.\n");
        return;
    }

    fine = 0.0;
    if (now > loans[loanIndex].dueDate) {
        lateSeconds = now - loans[loanIndex].dueDate;
        lateDays = (int)(lateSeconds / (24 * 60 * 60));
        if (lateSeconds % (24 * 60 * 60) != 0) lateDays++;
        fine = lateDays * finePerDay;
    }

    loans[loanIndex].returnDate = now;
    loans[loanIndex].fine = fine;
    strcpy(loans[loanIndex].status, "RETURNED");
    loans[loanIndex].finePaid = fine <= 0.0 ? 1 : 0;

    bookIndex = findBookById(bookId);
    if (bookIndex < 0) {
        printf("Rejected: issued book no longer exists.\n");
        strcpy(loans[loanIndex].status, "ISSUED");
        loans[loanIndex].returnDate = (time_t)0;
        loans[loanIndex].fine = 0.0;
        loans[loanIndex].finePaid = 1;
        return;
    }

    if (fine > 0.0) {
        printf("Late fine: %.2f. Collect now? (y/N): ", fine);
        if (scanf(" %c", &collect) == 1 &&
            (collect == 'y' || collect == 'Y')) {
            loans[loanIndex].finePaid = 1;
        }
    }

    books[bookIndex].copies++;
    if (!saveLoans() || !saveBooks()) {
        books[bookIndex].copies--;
        strcpy(loans[loanIndex].status, "ISSUED");
        loans[loanIndex].returnDate = (time_t)0;
        loans[loanIndex].fine = 0.0;
        loans[loanIndex].finePaid = 1;
        printf("Rejected: could not safely persist return transaction.\n");
        return;
    }
    logTransaction("RETURN", memberId, bookId,
                    loans[loanIndex].issueDate,
                    loans[loanIndex].dueDate, now, fine);
    logAudit("RETURN", memberId, "book returned");
    printf("Book returned successfully. Fine collected: %s\n",
           loans[loanIndex].finePaid ? "yes" : "no");
}


void registration(void) {
    char password[64];
    char confirm[64];
    int role;
    int character;

    if (!loadUsers()) {
        return;
    }
    if (userCount >= 100) {
        printf("User limit reached.\n");
        return;
    }

    printf("\n===== REGISTRATION =====\n");
    printf("Select role:\n");
    printf("1. Student\n");
    printf("2. Teacher\n");
    printf("3. Librarian\n");
    printf("Enter choice: ");
    scanf("%d", &role);

    if (role == 1) {
        strcpy(users[userCount].role, "Student");
    } else if (role == 2) {
        strcpy(users[userCount].role, "Teacher");
    } else if (role == 3) {
        strcpy(users[userCount].role, "Librarian");
    } else {
        printf("Invalid role.\n");
        return;
    }

    printf("Enter name: ");
    if (scanf(" %49[^\t\r\n]", users[userCount].name) != 1) {
        printf("Invalid name.\n");
        return;
    }
    while ((character = getchar()) != '\n' && character != EOF) {
    }
    printf("Enter DIU email: ");
    scanf("%59s", users[userCount].email);

    if (validEmail(users[userCount].email) == 0) {
        printf("Invalid email.\n");
        return;
    }
    if (findUser(users[userCount].email) != -1) {
        printf("Email already registered.\n");
        return;
    }

    if (!readPassword("Enter password: ", password, sizeof(password))) {
        return;
    }
    if (!isStrongPassword(password)) {
        printf("Weak password. Try a stronger password.\n");
        return;
    }
    if (!readPassword("Confirm password: ", confirm, sizeof(confirm))) {
        return;
    }
    if (strcmp(password, confirm) != 0) {
        printf("Passwords do not match.\n");
        return;
    }

    if (!hashPassword(password, users[userCount].password,
                      sizeof(users[userCount].password))) {
        printf("Could not secure the password.\n");
        return;
    }
    if (!setSecurityQuestion(&users[userCount].securityQuestionId,
                             users[userCount].securityAnswer)) {
        return;
    }
    users[userCount].id = nextUserId();
    userCount++;
    if (!saveUsers()) {
        userCount--;
        printf("Registration failed: could not save users.csv.\n");
        return;
    }
    logAudit("ADD", users[userCount - 1].id,
             "student/teacher/librarian account registered");
    printf("Registration successful. Unique account ID: %d\n",
           users[userCount - 1].id);
}

void forgotPassword(void) {
    char email[60];
    char password[64];
    char confirm[64];
    int index;

    if (!loadUsers()) {
        return;
    }
    printf("Enter email: ");
    scanf("%59s", email);
    index = findUser(email);
    if (index == -1) {
        printf("Account not found.\n");
        return;
    }
    if (strcmp(users[index].role, "Admin") == 0) {
        printf("Password reset is not available for admin accounts.\n");
        return;
    }

    if (getSecurityQuestion(users[index].securityQuestionId) == NULL) {
        printf("No security question is set. Sign in to set one before resetting your password.\n");
        return;
    }
    printf("Security question: %s\n",
           getSecurityQuestion(users[index].securityQuestionId));
    printf("Answer (one word, no spaces): ");
    if (scanf("%63s", confirm) != 1 ||
        !securityAnswersMatch(users[index].securityAnswer, confirm)) {
        printf("Security answer does not match.\n");
        return;
    }

    if (!readPassword("Enter new password: ", password, sizeof(password))) {
        return;
    }
    if (!isStrongPassword(password)) {
        printf("Weak password. Try a stronger password.\n");
        return;
    }
    if (!readPassword("Confirm new password: ", confirm, sizeof(confirm))) {
        return;
    }
    if (strcmp(password, confirm) != 0) {
        printf("Passwords do not match.\n");
        return;
    }
    if (!hashPassword(password, users[index].password,
                      sizeof(users[index].password))) {
        printf("Could not secure the new password.\n");
        return;
    }
    saveUsers();
    printf("Password changed successfully.\n");
}

void viewUsers(void) {
    int i;
    if (!loadUsers()) {
        return;
    }
    printf("\nID\tName\tEmail\tRole\n");
    for (i = 0; i < userCount; i++) {
        printf("%d\t%s\t%s\t%s\n",
               users[i].id, users[i].name,
               users[i].email, users[i].role);
    }
}

void addBook(void) {
    loadBooks();
    if (bookCount >= 100) {
        printf("Book limit reached.\n");
        return;
    }

    books[bookCount].id = bookCount + 1;
    printf("Enter title (no spaces): ");
    scanf("%49s", books[bookCount].title);
    printf("Enter author (no spaces): ");
    scanf("%49s", books[bookCount].author);
    printf("Enter category (no spaces): ");
    scanf("%29s", books[bookCount].category);
    printf("Enter copies: ");
    scanf("%d", &books[bookCount].copies);
    if (books[bookCount].copies < 0) {
        printf("Invalid copies.\n");
        return;
    }

    bookCount++;
    saveBooks();
    logAudit("ADD", 0, "book added");
    printf("Book added successfully.\n");
}

void updateBook(void) {
    int id;
    int i;

    loadBooks();
    printf("Enter book ID: ");
    scanf("%d", &id);
    for (i = 0; i < bookCount; i++) {
        if (books[i].id == id) {
            printf("Enter new title: ");
            scanf("%49s", books[i].title);
            printf("Enter new author: ");
            scanf("%49s", books[i].author);
            printf("Enter new category: ");
            scanf("%29s", books[i].category);
            printf("Enter new copies: ");
            scanf("%d", &books[i].copies);
            if (books[i].copies < 0) {
                printf("Invalid copies.\n");
                return;
            }
            saveBooks();
            logAudit("UPDATE", 0, "book updated");
            printf("Book updated successfully.\n");
            return;
        }
    }
    printf("Book not found.\n");
}

void deleteBook(void) {
    int id;
    int i;
    int j;

    loadBooks();
    printf("Enter book ID: ");
    scanf("%d", &id);
    for (i = 0; i < bookCount; i++) {
        if (books[i].id == id) {
            for (j = i; j < bookCount - 1; j++) {
                books[j] = books[j + 1];
            }
            bookCount--;
            saveBooks();
            logAudit("DELETE", 0, "book deleted");
            printf("Book deleted successfully.\n");
            return;
        }
    }
    printf("Book not found.\n");
}

void viewBooks(void) {
    int i;

    loadBooks();
    printf("\n===== BOOK LIST =====\n");
    printf("ID\tTitle\tAuthor\tCategory\tCopies\n");
    for (i = 0; i < bookCount; i++) {
        printf("%d\t%s\t%s\t%s\t%d\n",
               books[i].id, books[i].title, books[i].author,
               books[i].category, books[i].copies);
    }
}

void searchBook(void) {
    char text[50];
    int choice;
    int i;
    int found = 0;

    loadBooks();
    printf("Search by 1-ID 2-Title 3-Author 4-Category: ");
    scanf("%d", &choice);
    printf("Enter search text: ");
    scanf("%49s", text);

    for (i = 0; i < bookCount; i++) {
        if ((choice == 1 && books[i].id == atoi(text)) ||
            (choice == 2 && strstr(books[i].title, text) != NULL) ||
            (choice == 3 && strstr(books[i].author, text) != NULL) ||
            (choice == 4 && strstr(books[i].category, text) != NULL)) {
            printf("ID: %d, Title: %s, Author: %s, Category: %s, Copies: %d\n",
                   books[i].id, books[i].title, books[i].author,
                   books[i].category, books[i].copies);
            found = 1;
        }
    }
    if (found == 0) {
        printf("Book not found.\n");
    }
}

void adminDashboard(int userIndex);
void librarianDashboard(int userIndex);
void studentDashboard(int userIndex);
void teacherDashboard(int userIndex);
void logAudit(const char action[], int userId, const char details[]);

static int loadReservations(void);
static int saveReservations(void);
static int loadRecommendations(void);
static int saveRecommendations(void);

static int nextReservationId(void) {
    int i;
    int maximum = 0;
    for (i = 0; i < reservationCount; i++) {
        if (reservations[i].id > maximum) maximum = reservations[i].id;
    }
    return maximum + 1;
}

static int loadReservations(void) {
    FILE *file = fopen("reservations.txt", "r");
    char status[12];
    long long reservedValue;
    reservationCount = 0;

    if (file == NULL) return 1;
    while (reservationCount < 500 &&
           fscanf(file, "%d,%d,%d,%lld,%11[^,\n]\n",
                  &reservations[reservationCount].id,
                  &reservations[reservationCount].memberId,
                  &reservations[reservationCount].bookId,
                  &reservedValue, status) == 5) {
        reservations[reservationCount].reservedDate = (time_t)reservedValue;
        strncpy(reservations[reservationCount].status, status,
                sizeof(reservations[reservationCount].status) - 1);
        reservations[reservationCount].status[
            sizeof(reservations[reservationCount].status) - 1] = '\0';
        reservationCount++;
    }
    fclose(file);
    return 1;
}

static int saveReservations(void) {
    FILE *file = fopen("reservations.txt.tmp", "w");
    int i;
    if (file == NULL) return 0;
    for (i = 0; i < reservationCount; i++) {
        if (fprintf(file, "%d,%d,%d,%lld,%s\n",
                    reservations[i].id, reservations[i].memberId,
                    reservations[i].bookId,
                    (long long)reservations[i].reservedDate,
                    reservations[i].status) < 0) {
            fclose(file);
            remove("reservations.txt.tmp");
            return 0;
        }
    }
    if (fclose(file) != 0) {
        remove("reservations.txt.tmp");
        return 0;
    }
    remove("reservations.txt");
    if (rename("reservations.txt.tmp", "reservations.txt") != 0) return 0;
    return 1;
}

static int loadRecommendations(void) {
    FILE *file = fopen("recommendations.txt", "r");
    recommendationCount = 0;
    if (file == NULL) return 1;
    while (recommendationCount < 500 &&
           fscanf(file, "%d|%d|%79[^|]|%79[^|]|%159[^\n]\n",
                  &recommendations[recommendationCount].id,
                  &recommendations[recommendationCount].teacherId,
                  recommendations[recommendationCount].title,
                  recommendations[recommendationCount].author,
                  recommendations[recommendationCount].reason) == 5) {
        recommendationCount++;
    }
    fclose(file);
    return 1;
}

static int saveRecommendations(void) {
    FILE *file = fopen("recommendations.txt.tmp", "w");
    int i;
    if (file == NULL) return 0;
    for (i = 0; i < recommendationCount; i++) {
        if (fprintf(file, "%d|%d|%s|%s|%s\n",
                    recommendations[i].id,
                    recommendations[i].teacherId,
                    recommendations[i].title,
                    recommendations[i].author,
                    recommendations[i].reason) < 0) {
            fclose(file);
            remove("recommendations.txt.tmp");
            return 0;
        }
    }
    if (fclose(file) != 0) {
        remove("recommendations.txt.tmp");
        return 0;
    }
    remove("recommendations.txt");
    if (rename("recommendations.txt.tmp", "recommendations.txt") != 0)
        return 0;
    return 1;
}

void reserveBook(int memberIndex) {
    int bookId;
    int bookIndex;
    int i;
    int memberId;

    if (memberIndex < 0 || userCount <= memberIndex) return;
    memberId = users[memberIndex].id;
    if (strcmp(users[memberIndex].role, "Student") != 0 &&
        strcmp(users[memberIndex].role, "Teacher") != 0) {
        printf("Rejected: only Students and Teachers may reserve books.\n");
        return;
    }
    loadBooks();
    loadReservations();
    printf("Book ID: ");
    if (scanf("%d", &bookId) != 1) {
        printf("Invalid book ID.\n");
        return;
    }
    bookIndex = findBookById(bookId);
    if (bookIndex < 0) {
        printf("Rejected: book ID not found.\n");
        return;
    }
    if (books[bookIndex].copies > 0) {
        printf("Rejected: book is currently available; reservation not needed.\n");
        return;
    }
    for (i = 0; i < reservationCount; i++) {
        if (reservations[i].memberId == memberId &&
            reservations[i].bookId == bookId &&
            strcmp(reservations[i].status, "ACTIVE") == 0) {
            printf("Rejected: you already reserved this book.\n");
            return;
        }
    }
    if (reservationCount >= 500) {
        printf("Rejected: reservation limit reached.\n");
        return;
    }
    reservations[reservationCount].id = nextReservationId();
    reservations[reservationCount].memberId = memberId;
    reservations[reservationCount].bookId = bookId;
    reservations[reservationCount].reservedDate = time(NULL);
    strcpy(reservations[reservationCount].status, "ACTIVE");
    reservationCount++;
    if (!saveReservations()) {
        reservationCount--;
        printf("Rejected: could not save reservation.\n");
        return;
    }
    logTransaction("RESERVE", memberId, bookId, time(NULL), 0, 0, 0.0);
    logAudit("RESERVE", memberId,
             "member reserved a book");
    printf("Book reserved successfully.\n");
}

void renewBook(int memberIndex) {
    int bookId;
    int i;
    int loanIndex = -1;
    int memberId;
    int period;
    time_t now = time(NULL);

    if (memberIndex < 0 || userCount <= memberIndex) return;
    memberId = users[memberIndex].id;
    loadLoans();
    loadReservations();
    printf("Book ID to renew: ");
    if (scanf("%d", &bookId) != 1) {
        printf("Invalid book ID.\n");
        return;
    }
    for (i = 0; i < loanCount; i++) {
        if (loans[i].memberId == memberId &&
            loans[i].bookId == bookId &&
            strcmp(loans[i].status, "ISSUED") == 0) {
            loanIndex = i;
            break;
        }
    }
    if (loanIndex < 0) {
        printf("Rejected: no issued loan matches this member and book.\n");
        return;
    }
    if (loans[loanIndex].renewCount >= 1) {
        printf("Rejected: this book has already been renewed once.\n");
        return;
    }
    if (loans[loanIndex].dueDate < now) {
        printf("Rejected: overdue books cannot be renewed.\n");
        return;
    }
    if (loans[loanIndex].fine > 0.0 && loans[loanIndex].finePaid == 0) {
        printf("Rejected: unpaid fines block renewal.\n");
        return;
    }
    for (i = 0; i < reservationCount; i++) {
        if (reservations[i].bookId == bookId &&
            strcmp(reservations[i].status, "ACTIVE") == 0) {
            printf("Rejected: a reservation blocks renewal.\n");
            return;
        }
    }
    period = strcmp(users[memberIndex].role, "Teacher") == 0
                 ? teacherDays : studentDays;
    loans[loanIndex].dueDate += (time_t)period * 24 * 60 * 60;
    loans[loanIndex].renewCount++;
    if (!saveLoans()) {
        loans[loanIndex].dueDate -= (time_t)period * 24 * 60 * 60;
        loans[loanIndex].renewCount--;
        printf("Rejected: could not save renewal.\n");
        return;
    }
    logTransaction("RENEW", memberId, bookId, loans[loanIndex].issueDate,
                   loans[loanIndex].dueDate, 0, loans[loanIndex].fine);
    printf("Renewal successful. New due date: ");
    {
        char dueText[11];
        formatDate(loans[loanIndex].dueDate, dueText, sizeof(dueText));
        printf("%s\n", dueText);
    }
}

void recommendBook(int memberIndex) {
    char title[80];
    char author[80];
    char reason[160];
    int maximum = 0;
    int i;

    if (memberIndex < 0 || userCount <= memberIndex) return;
    if (strcmp(users[memberIndex].role, "Teacher") != 0) {
        printf("Rejected: only Teachers may submit recommendations.\n");
        return;
    }
    printf("Recommended title: ");
    if (scanf(" %79[^\n]", title) != 1) {
        printf("Invalid title.\n");
        return;
    }
    printf("Author: ");
    if (scanf(" %79[^\n]", author) != 1) {
        printf("Invalid author.\n");
        return;
    }
    printf("Reason: ");
    if (scanf(" %159[^\n]", reason) != 1) {
        printf("Invalid reason.\n");
        return;
    }
    loadRecommendations();
    for (i = 0; i < recommendationCount; i++) {
        if (recommendations[i].id > maximum) maximum = recommendations[i].id;
    }
    if (recommendationCount >= 500) {
        printf("Rejected: recommendation limit reached.\n");
        return;
    }
    recommendations[recommendationCount].id = maximum + 1;
    recommendations[recommendationCount].teacherId =
        users[memberIndex].id;
    strncpy(recommendations[recommendationCount].title, title,
            sizeof(recommendations[recommendationCount].title) - 1);
    recommendations[recommendationCount].title[
        sizeof(recommendations[recommendationCount].title) - 1] = '\0';
    strncpy(recommendations[recommendationCount].author, author,
            sizeof(recommendations[recommendationCount].author) - 1);
    recommendations[recommendationCount].author[
        sizeof(recommendations[recommendationCount].author) - 1] = '\0';
    strncpy(recommendations[recommendationCount].reason, reason,
            sizeof(recommendations[recommendationCount].reason) - 1);
    recommendations[recommendationCount].reason[
        sizeof(recommendations[recommendationCount].reason) - 1] = '\0';
    recommendationCount++;
    if (!saveRecommendations()) {
        recommendationCount--;
        printf("Rejected: could not save recommendation.\n");
        return;
    }
    printf("Book recommendation submitted.\n");
}

void logAudit(const char action[], int userId, const char details[]) {
    FILE *file = fopen("audit.txt", "a");
    char dateText[20];
    time_t now = time(NULL);
    struct tm *parts = localtime(&now);

    if (file == NULL) return;
    if (parts == NULL) strcpy(dateText, "unknown");
    else strftime(dateText, sizeof(dateText), "%Y-%m-%d %H:%M:%S", parts);
    fprintf(file, "%s|user=%d|action=%s|%s\n",
            dateText, userId, action, details);
    fclose(file);
}

void viewBorrowingHistory(int memberIndex) {
    int i;
    int found = 0;
    int memberId;
    time_t now = time(NULL);

    if (memberIndex < 0 || userCount <= memberIndex) return;
    memberId = users[memberIndex].id;
    loadLoans();
    printf("\n===== BORROWING HISTORY =====\n");
    for (i = 0; i < loanCount; i++) {
        char dueText[11];
        char issueText[11];
        char returnText[11];
        if (loans[i].memberId != memberId) continue;
        found = 1;
        formatDate(loans[i].issueDate, issueText, sizeof(issueText));
        formatDate(loans[i].dueDate, dueText, sizeof(dueText));
        formatDate(loans[i].returnDate, returnText, sizeof(returnText));
        printf("Loan %d | Book %d | Issue %s | Due %s | Status %s",
               loans[i].id, loans[i].bookId, issueText, dueText,
               loans[i].status);
        if (strcmp(loans[i].status, "ISSUED") == 0 &&
            loans[i].dueDate < now) {
            printf(" | OVERDUE");
        }
        if (strcmp(loans[i].status, "RETURNED") == 0) {
            printf(" | Returned %s", returnText);
        }
        printf(" | Fine %.2f | Paid %s\n", loans[i].fine,
               loans[i].finePaid ? "yes" : "no");
    }
    if (!found) printf("No borrowing history found.\n");
}

void viewOverdueAlerts(int memberIndex) {
    int i;
    int memberId = memberIndex >= 0 && memberIndex < userCount
                       ? users[memberIndex].id : -1;
    time_t now = time(NULL);
    int found = 0;

    loadLoans();
    printf("\n===== OVERDUE ALERTS =====\n");
    for (i = 0; i < loanCount; i++) {
        if (memberId >= 0 && loans[i].memberId != memberId) continue;
        if (strcmp(loans[i].status, "ISSUED") == 0 &&
            loans[i].dueDate < now) {
            char dueText[11];
            formatDate(loans[i].dueDate, dueText, sizeof(dueText));
            printf("OVERDUE: member %d, book %d, due %s\n",
                   loans[i].memberId, loans[i].bookId, dueText);
            found = 1;
        }
    }
    if (!found) printf("No overdue books.\n");
}

void viewLowAvailabilityAlerts(void) {
    int i;
    int found = 0;

    loadBooks();
    printf("\n===== LOW AVAILABILITY ALERTS =====\n");
    for (i = 0; i < bookCount; i++) {
        if (books[i].copies < lowStockThreshold) {
            printf("LOW STOCK: book %d, %s, available copies %d (minimum %d)\n",
                   books[i].id, books[i].title, books[i].copies,
                   lowStockThreshold);
            found = 1;
        }
    }
    if (!found) printf("No low-availability books.\n");
}

void viewTransactionHistory(void) {
    FILE *file = fopen("transactions.txt", "r");
    char line[256];
    int found = 0;

    printf("\n===== TRANSACTION HISTORY =====\n");
    if (file == NULL) {
        printf("No transactions recorded.\n");
        return;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        printf("%s", line);
        found = 1;
    }
    fclose(file);
    if (!found) printf("No transactions recorded.\n");
}

void generateReport(const char exportName[]) {
    FILE *export = NULL;
    int i;

    if (exportName != NULL) {
        export = fopen(exportName, "w");
        if (export == NULL) {
            printf("Could not create report file %s.\n", exportName);
            return;
        }
    }

#define REPORT_PRINTF(...) do { if (export) fprintf(export, __VA_ARGS__); printf(__VA_ARGS__); } while (0)
    REPORT_PRINTF("===== LIBRARY REPORT =====\n");
    REPORT_PRINTF("BOOKS\n");
    loadBooks();
    for (i = 0; i < bookCount; i++) {
        REPORT_PRINTF("%d,%s,%s,%s,%d\n",
                      books[i].id, books[i].title, books[i].author,
                      books[i].category, books[i].copies);
    }
    REPORT_PRINTF("MEMBERS\n");
    loadUsers();
    for (i = 0; i < userCount; i++) {
        REPORT_PRINTF("%d,%s,%s,%s\n",
                      users[i].id, users[i].name,
                      users[i].email, users[i].role);
    }
    REPORT_PRINTF("CIRCULATION AND FINES\n");
    loadLoans();
    for (i = 0; i < loanCount; i++) {
        char issueText[11];
        char dueText[11];
        formatDate(loans[i].issueDate, issueText, sizeof(issueText));
        formatDate(loans[i].dueDate, dueText, sizeof(dueText));
        REPORT_PRINTF("%d,%d,%d,%s,%s,%s,%.2f,%s\n",
                      loans[i].id, loans[i].memberId, loans[i].bookId,
                      issueText, dueText, loans[i].status,
                      loans[i].fine,
                      loans[i].finePaid ? "paid" : "unpaid");
    }
#undef REPORT_PRINTF
    if (export != NULL) {
        fclose(export);
        printf("Report exported to %s.\n", exportName);
    }
}

void exportReport(void) {
    int choice;
    printf("Export format 1-TXT 2-CSV: ");
    if (scanf("%d", &choice) != 1) {
        printf("Invalid report format.\n");
        return;
    }
    if (choice == 1) generateReport("library_report.txt");
    else if (choice == 2) generateReport("library_report.csv");
    else printf("Invalid report format.\n");
}

static int copyFile(const char source[], const char destination[]) {
    FILE *in = fopen(source, "rb");
    FILE *out;
    char buffer[1024];
    size_t count;

    if (in == NULL) return 0;
    out = fopen(destination, "wb");
    if (out == NULL) {
        fclose(in);
        return 0;
    }
    while ((count = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, count, out) != count) {
            fclose(in);
            fclose(out);
            remove(destination);
            return 0;
        }
    }
    if (ferror(in) || fclose(out) != 0) {
        fclose(in);
        return 0;
    }
    fclose(in);
    return 1;
}

void backupData(void) {
    int success =
        copyFile("users.csv", "users.backup.csv") &&
        copyFile("books.txt", "books.backup.txt") &&
        copyFile("loans.txt", "loans.backup.txt") &&
        copyFile("transactions.txt", "transactions.backup.txt");
    if (success) {
        printf("Backup completed for users, books, loans, and transactions.\n");
    } else {
        printf("Backup failed. Ensure source data files exist and are readable.\n");
    }
}

void restoreData(void) {
    int success =
        copyFile("users.backup.csv", "users.csv") &&
        copyFile("books.backup.txt", "books.txt") &&
        copyFile("loans.backup.txt", "loans.txt") &&
        copyFile("transactions.backup.txt", "transactions.txt");
    if (success) {
        printf("Restore completed.\n");
        loadUsers();
        loadBooks();
        loadLoans();
    } else {
        printf("Restore failed. A complete backup set must exist.\n");
    }
}

void adminDashboard(int userIndex) {
    int choice;
    (void)userIndex;
    do {
        printf("\n===== ADMIN DASHBOARD =====\n");
        printf("1. View users\n");
        printf("2. Create member account\n");
        printf("3. Update member account\n");
        printf("4. Delete member account\n");
        printf("5. Add book\n");
        printf("6. Update book\n");
        printf("7. Delete book\n");
        printf("8. View books\n");
        printf("9. Search book\n");
        printf("10. Configure borrowing/fine rules\n");
        printf("11. View borrowing/fine rules\n");
        printf("12. Overdue alerts\n");
        printf("13. Low availability alerts\n");
        printf("14. View transaction history\n");
        printf("15. Generate/export report\n");
        printf("16. Backup data\n");
        printf("17. Restore data\n");
        printf("0. Logout\n");
        printf("Enter choice: ");
        scanf("%d", &choice);
        if (choice == 1) viewUsers();
        if (choice == 2) createMember();
        if (choice == 3) updateMember();
        if (choice == 4) deleteMember();
        if (choice == 5) addBook();
        if (choice == 6) updateBook();
        if (choice == 7) deleteBook();
        if (choice == 8) viewBooks();
        if (choice == 9) searchBook();
        if (choice == 10) configureRules();
        if (choice == 11) viewRules();
        if (choice == 12) viewOverdueAlerts(-1);
        if (choice == 13) viewLowAvailabilityAlerts();
        if (choice == 14) viewTransactionHistory();
        if (choice == 15) exportReport();
        if (choice == 16) backupData();
        if (choice == 17) restoreData();
        if (choice == 0) printf("Admin logged out.\n");
    } while (choice != 0);
}

void librarianDashboard(int userIndex) {
    int choice;
    (void)userIndex;
    do {
        printf("\n===== LIBRARIAN DASHBOARD =====\n");
        printf("1. Add book\n");
        printf("2. Update book\n");
        printf("3. Delete book\n");
        printf("4. View books\n");
        printf("5. Search book\n");
        printf("6. Issue book\n");
        printf("7. Return book\n");
        printf("8. View borrowing/fine rules\n");
        printf("9. Overdue alerts\n");
        printf("10. Low availability alerts\n");
        printf("11. View transaction history\n");
        printf("0. Logout\n");
        printf("Enter choice: ");
        scanf("%d", &choice);
        if (choice == 1) addBook();
        if (choice == 2) updateBook();
        if (choice == 3) deleteBook();
        if (choice == 4) viewBooks();
        if (choice == 5) searchBook();
        if (choice == 6) issueBook();
        if (choice == 7) returnBook();
        if (choice == 8) viewRules();
        if (choice == 9) viewOverdueAlerts(-1);
        if (choice == 10) viewLowAvailabilityAlerts();
        if (choice == 11) viewTransactionHistory();
        if (choice == 0) printf("Librarian logged out.\n");
    } while (choice != 0);
}

void studentDashboard(int userIndex) {
    int choice;
    do {
        printf("\n===== STUDENT DASHBOARD =====\n");
        printf("1. View books\n");
        printf("2. Search book\n");
        printf("3. Reserve book\n");
        printf("4. Renew issued book\n");
        printf("5. View my borrowing history\n");
        printf("6. View my overdue alerts\n");
        printf("7. View low availability alerts\n");
        printf("0. Logout\n");
        printf("Enter choice: ");
        scanf("%d", &choice);
        if (choice == 1) viewBooks();
        if (choice == 2) searchBook();
        if (choice == 3) reserveBook(userIndex);
        if (choice == 4) renewBook(userIndex);
        if (choice == 5) viewBorrowingHistory(userIndex);
        if (choice == 6) viewOverdueAlerts(userIndex);
        if (choice == 7) viewLowAvailabilityAlerts();
        if (choice == 0) printf("Student logged out.\n");
    } while (choice != 0);
}

void teacherDashboard(int userIndex) {
    int choice;
    do {
        printf("\n===== TEACHER DASHBOARD =====\n");
        printf("1. View books\n");
        printf("2. Search book\n");
        printf("3. Reserve book\n");
        printf("4. Renew issued book\n");
        printf("5. Recommend a book\n");
        printf("6. View my borrowing history\n");
        printf("7. View my overdue alerts\n");
        printf("8. View low availability alerts\n");
        printf("0. Logout\n");
        printf("Enter choice: ");
        scanf("%d", &choice);
        if (choice == 1) viewBooks();
        if (choice == 2) searchBook();
        if (choice == 3) reserveBook(userIndex);
        if (choice == 4) renewBook(userIndex);
        if (choice == 5) recommendBook(userIndex);
        if (choice == 6) viewBorrowingHistory(userIndex);
        if (choice == 7) viewOverdueAlerts(userIndex);
        if (choice == 8) viewLowAvailabilityAlerts();
        if (choice == 0) printf("Teacher logged out.\n");
    } while (choice != 0);
}

void login(void) {
    char email[60];
    char password[64];
    char roleName[20];
    int role;
    int index;

    if (!loadUsers()) {
        return;
    }
    printf("\n===== LOGIN =====\n");
    printf("Select role:\n");
    printf("1. Admin\n");
    printf("2. Librarian\n");
    printf("3. Student\n");
    printf("4. Teacher\n");
    printf("Enter role: ");
    scanf("%d", &role);

    if (role == 1) strcpy(roleName, "Admin");
    if (role == 2) strcpy(roleName, "Librarian");
    if (role == 3) strcpy(roleName, "Student");
    if (role == 4) strcpy(roleName, "Teacher");
    if (role < 1 || role > 4) {
        printf("Invalid role.\n");
        return;
    }

    printf("Enter email: ");
    scanf("%59s", email);
    if (!readPassword("Enter password: ", password, sizeof(password))) {
        return;
    }

    index = findUser(email);
    if (index == -1) {
        printf("Account not found.\n");
        return;
    }
    if (strcmp(users[index].role, roleName) != 0) {
        printf("Role does not match.\n");
        return;
    }
    if (!passwordMatches(users[index].password, password)) {
        printf("Wrong password.\n");
        return;
    }

    if (role != 1 &&
        getSecurityQuestion(users[index].securityQuestionId) == NULL) {
        printf("Set a security question for password recovery.\n");
        if (!setSecurityQuestion(&users[index].securityQuestionId,
                                 users[index].securityAnswer)) {
            return;
        }
        saveUsers();
    }

    printf("Login successful. Welcome %s!\n", users[index].name);
    if (role == 1) adminDashboard(index);
    if (role == 2) librarianDashboard(index);
    if (role == 3) studentDashboard(index);
    if (role == 4) teacherDashboard(index);
}

int main(void) {
    int choice;

    createAdmin();
    loadRules();

    do {
        printf("\n=================================\n");
        printf(" DIU LIBRARY MANAGEMENT SYSTEM\n");
        printf("=================================\n");
        printf("1. Login\n");
        printf("2. Registration\n");
        printf("3. Forgot Password\n");
        printf("0. Exit\n");
        printf("Enter choice: ");
        scanf("%d", &choice);

        if (choice == 1) login();
        if (choice == 2) registration();
        if (choice == 3) forgotPassword();
        if (choice == 0) printf("Thank you.\n");
        if (choice < 0 || choice > 3) printf("Invalid choice.\n");
    } while (choice != 0);

    return 0;
}
