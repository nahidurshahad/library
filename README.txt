DIU Library Management System - Beginner Version

Source
- main.c

Compile
Windows (MinGW): gcc -std=c11 -Wall -Wextra main.c -lbcrypt -o library.exe
Linux/macOS (OpenSSL): gcc -std=c11 -Wall -Wextra main.c -lcrypto -o library

Run
Windows: library.exe
Linux/macOS: ./library

Default admin
Email: admin@diu.edu.bd
Password: Admin@123

Password rules
- At least 8 characters
- At least one uppercase letter and one lowercase letter
- At least one number
- At least one special character (for example: !, @, or #)
- Password input is masked by default. Choose y at the prompt to show it while typing.

Password recovery
- Choose one of the six security questions when creating or changing a password.
- Existing accounts are asked to choose one after their next successful login.
- The answer is case-insensitive and must be entered as one word (no spaces).
- You must answer the selected question correctly before resetting a password.

Data files
- users.csv
- books.txt
- loans.txt
- transactions.txt
- rules.txt
- reservations.txt
- recommendations.txt
- audit.txt
- library_report.txt
- library_report.csv
- users.backup.csv
- books.backup.txt
- loans.backup.txt
- transactions.backup.txt
- Account data is stored as CSV in users.csv.
 - Newly registered Students, Teachers, and Librarians are written immediately to users.csv.
 - Active and returned loans are stored in loans.txt.
 - Issue and return actions are appended to transactions.txt.
 - Borrowing limits, loan periods, and fine rules are stored in rules.txt.
 - Reservations are stored in reservations.txt.
 - Teacher purchase recommendations are stored in recommendations.txt.
 - Add/update/delete/issue/return/reserve/renew actions are appended to audit.txt.
 - Reports can be exported as library_report.txt or library_report.csv.
 - Admin can create and restore the backup files listed above.

Security note
- Passwords are stored as salted PBKDF2-HMAC-SHA-256 hashes in users.csv, not encrypted.
- Existing plaintext passwords are hashed and saved when the program starts.
- Security answers remain plaintext in users.csv.
- Security questions are not suitable as the only recovery method for production systems.
