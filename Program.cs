using SecurePasswordManager.Authentication;
using SecurePasswordManager.Clipboard;
using SecurePasswordManager.Encryption;
using SecurePasswordManager.Logging;
using SecurePasswordManager.Storage;
using SecurePasswordManager.Validation;
using SecurePasswordManager.Vault;
using SecurePasswordManager.Clipboard;
using TextCopy;

var storage = new VaultStorage("vault.dat");
var authService = new MasterPasswordService();
var encryptionService = new EncryptionService();
var securityLogger = new SecurityLogger("security.log");

var vaultService = new VaultService(
    storage,
    authService,
    encryptionService
);

// Handle Ctrl+C safely
Console.CancelKeyPress += (sender, e) =>
{
    e.Cancel = true;

    ClipboardCleanup.ClearIfUnchanged();

    vaultService.LockVault();

    securityLogger.Log(
        "ApplicationExit",
        "CancelledByUser"
    );

    Console.WriteLine();
    Console.WriteLine(
        "Vault locked. Exiting safely."
    );

    Environment.Exit(0);
};

try
{
    RunApplication(
        vaultService,
        securityLogger
    );
}
catch (Exception)
{
    securityLogger.Log(
        "ApplicationError",
        "Failure"
    );

    Console.WriteLine(
        "An unexpected error occurred. Please try again."
    );
}
finally
{
    ClipboardCleanup.ClearIfUnchanged();
    vaultService.LockVault();
}


static void RunApplication(
    VaultService vaultService,
    SecurityLogger securityLogger)
{
    Console.WriteLine("Secure Password Manager");
    Console.WriteLine();

    // CREATE NEW VAULT
    if (!vaultService.VaultExists())
    {
        Console.WriteLine("No vault found.");
        Console.Write("Create master password: ");

        string masterPassword = ReadPassword();

        if (!InputValidator.IsValidPassword(masterPassword))
        {
            Console.WriteLine(
                "Master password must be between 8 and 200 characters and contain no control characters."
            );

            return;
        }

        try
        {
            vaultService.CreateVault(
                masterPassword
            );

            securityLogger.Log(
                "VaultCreation",
                "Success"
            );

            Console.WriteLine(
                "Vault created successfully."
            );
        }
        catch (Exception)
        {
            securityLogger.Log(
                "VaultCreation",
                "Failure"
            );

            Console.WriteLine(
                "Unable to create the vault."
            );

            return;
        }
    }

    // UNLOCK EXISTING VAULT

    else
    {
        const int maxAttempts = 3;
        bool unlocked = false;

        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            Console.Write("Enter master password: ");
            string masterPassword = ReadPassword();

            unlocked = vaultService.UnlockVault(masterPassword);

            if (unlocked)
            {
                securityLogger.Log(
                    "VaultUnlock",
                    "Success"
                );

                Console.WriteLine(
                    "Vault unlocked successfully."
                );

                break;
            }

            securityLogger.Log(
                "VaultUnlock",
                "Failure"
            );

            int remaining = maxAttempts - attempt;

            if (remaining > 0)
            {
                Console.WriteLine(
                    $"Authentication failed. {remaining} attempts remaining."
                );
            }
        }

        if (!unlocked)
        {
            Console.WriteLine(
                "Authentication failed. Maximum attempts reached."
            );

            return;
        }
    }


    bool running = true;


    while (running)
    {
        // Verify vault integrity before displaying the menu.
        try
        {
            vaultService.VerifyActiveVaultIntegrity();
        }
        catch (VaultIntegrityException)
        {
            securityLogger.Log("VaultIntegrity", "Failure");

            ClipboardCleanup.ClearIfUnchanged();
            vaultService.LockVault();

            Console.WriteLine(
                "Security error: Vault file is missing or has changed."
            );

            Console.WriteLine(
                "Vault locked. Application will exit safely."
            );

            return;
        }

        Console.WriteLine();
        Console.WriteLine("=== Secure Password Manager ===");
        Console.WriteLine("1. Add credential");
        Console.WriteLine("2. List credentials");
        Console.WriteLine("3. Copy password to clipboard");
        Console.WriteLine("4. Update credential");
        Console.WriteLine("5. Delete credential");
        Console.WriteLine("6. Exit");

        Console.Write("Choose an option: ");

        string choice = Console.ReadLine() ?? string.Empty;

        // Check again after user input, because the vault
        // could have been deleted while waiting for input.
        try
        {
            vaultService.VerifyActiveVaultIntegrity();

            switch (choice)
            {
                case "1":
                    AddCredential(vaultService, securityLogger);
                    break;

                case "2":
                    ListCredentials(vaultService);
                    break;

                case "3":
                    CopyPassword(vaultService, securityLogger);
                    break;

                case "4":
                    UpdateCredential(vaultService, securityLogger);
                    break;

                case "5":
                    DeleteCredential(vaultService, securityLogger);
                    break;

                case "6":
                    ClipboardCleanup.ClearIfUnchanged();
                    vaultService.LockVault();

                    securityLogger.Log("VaultLock", "Success");

                    Console.WriteLine("Goodbye!");
                    return;

                default:
                    Console.WriteLine("Invalid option.");
                    break;
            }
        }
        catch (VaultIntegrityException)
        {
            securityLogger.Log("VaultIntegrity", "Failure");

            ClipboardCleanup.ClearIfUnchanged();
            vaultService.LockVault();

            Console.WriteLine(
                "Security error: Vault file is missing or has changed."
            );

            Console.WriteLine(
                "Vault locked. Application will exit safely."
            );

            return;
        }
    }

}



static void AddCredential(
    VaultService vaultService,
    SecurityLogger securityLogger)
{
    // Service name
    Console.Write(
        "Service (0 to cancel): "
    );

    string service =
        InputValidator.SanitizeText(
            Console.ReadLine()
            ?? string.Empty
        );

    if (service == "0")
    {
        Console.WriteLine(
            "Adding credential cancelled."
        );

        return;
    }

    if (!InputValidator
            .IsValidService(service))
    {
        Console.WriteLine(
            "Invalid service name."
        );

        return;
    }

    // Username
    Console.Write(
        "Username (0 to cancel): "
    );

    string username =
        InputValidator.SanitizeText(
            Console.ReadLine()
            ?? string.Empty
        );

    if (username == "0")
    {
        Console.WriteLine(
            "Adding credential cancelled."
        );

        return;
    }

    if (!InputValidator
            .IsValidUsername(username))
    {
        Console.WriteLine(
            "Invalid username."
        );

        return;
    }

    // Password
    Console.Write(
        "Password (0 to cancel): "
    );

    string password =
        ReadPassword();

    if (password == "0")
    {
        Console.WriteLine(
            "Adding credential cancelled."
        );

        return;
    }

    if (!InputValidator
            .IsValidPassword(password))
    {
        Console.WriteLine(
            "Password must be between 8 and 200 characters and contain no control characters."
        );

        return;
    }

    // Save credential
    try
    {
        vaultService.AddCredential(
            service,
            username,
            password
        );

        securityLogger.Log(
            "CredentialAdd",
            "Success"
        );

        Console.WriteLine(
            "Credential added successfully."
        );
    }
    catch (VaultIntegrityException)
    {
        throw;
    }
    catch (Exception)
    {
        securityLogger.Log(
            "CredentialAdd",
            "Failure"
        );

        Console.WriteLine(
            "Unable to add credential."
        );
    }
}



static void ListCredentials(VaultService vaultService)
{
    try
    {
        List<CredentialSummary> credentials =
            vaultService.GetCredentialSummaries();

        if (credentials.Count == 0)
        {
            Console.WriteLine("No credentials stored.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine("Stored credentials:");

        for (int i = 0; i < credentials.Count; i++)
        {
            Console.WriteLine(
                $"{i + 1}. {credentials[i].Service}"
            );

            Console.WriteLine(
                $"   Username: {credentials[i].Username}"
            );

            Console.WriteLine(
                "   Password: ********"
            );
        }
    }
    catch (VaultIntegrityException)
    {
        throw;
    }
    catch (Exception)
    {
        Console.WriteLine(
            "Unable to list credentials."
        );
    }
}





static void UpdateCredential(
    VaultService vaultService,
    SecurityLogger securityLogger)
{
    try
    {
        List<CredentialSummary> credentials =
            vaultService.GetCredentialSummaries();

        if (credentials.Count == 0)
        {
            Console.WriteLine("No credentials stored.");
            return;
        }

        ListCredentials(vaultService);


        Console.Write("Credential number to update (0 to go back): ");
        string input = Console.ReadLine() ?? string.Empty;

        if (input.Trim() == "0")
        {
            Console.WriteLine("Returning to main menu...");
            return;
        }


        if (!InputValidator.IsValidCredentialNumber(
            input, credentials.Count, out int index))
        {
            Console.WriteLine("Invalid credential number.");
            return;
        }

        CredentialSummary selected = credentials[index];

        Console.WriteLine();
        Console.WriteLine($"Service: {selected.Service}");
        Console.WriteLine($"Username: {selected.Username}");
        Console.WriteLine("Password: ********");

        Console.WriteLine();
        Console.WriteLine("What would you like to update?");
        Console.WriteLine("1. Service");
        Console.WriteLine("2. Username");
        Console.WriteLine("3. Password");
        Console.WriteLine("4. All fields");
        Console.WriteLine("5. Cancel");

        Console.Write("Choose an option: ");
        string choice = Console.ReadLine() ?? string.Empty;

        if (!InputValidator.IsValidMenuChoice(choice, 1, 5))
        {
            Console.WriteLine("Invalid option.");
            return;
        }

        if (choice == "5")
        {
            Console.WriteLine("Update cancelled.");
            return;
        }

        bool updated = false;

        switch (choice)
        {
            case "1":
                {
                    Console.Write("New service: ");
                    string service = InputValidator.SanitizeText(
                        Console.ReadLine() ?? string.Empty
                    );

                    if (!InputValidator.IsValidService(service))
                    {
                        Console.WriteLine("Invalid service name.");
                        return;
                    }

                    updated = vaultService.UpdateService(
                        index, service
                    );

                    break;
                }

            case "2":
                {
                    Console.Write("New username: ");
                    string username = InputValidator.SanitizeText(
                        Console.ReadLine() ?? string.Empty
                    );

                    if (!InputValidator.IsValidUsername(username))
                    {
                        Console.WriteLine("Invalid username.");
                        return;
                    }

                    updated = vaultService.UpdateUsername(
                        index, username
                    );

                    break;
                }

            case "3":
                {
                    Console.Write("New password: ");
                    string password = ReadPassword();

                    if (!InputValidator.IsValidPassword(password))
                    {
                        Console.WriteLine("Invalid password.");
                        return;
                    }

                    updated = vaultService.UpdatePassword(
                        index, password
                    );

                    break;
                }

            case "4":
                {
                    Console.Write("New service: ");
                    string service = InputValidator.SanitizeText(
                        Console.ReadLine() ?? string.Empty
                    );

                    if (!InputValidator.IsValidService(service))
                    {
                        Console.WriteLine("Invalid service name.");
                        return;
                    }

                    Console.Write("New username: ");
                    string username = InputValidator.SanitizeText(
                        Console.ReadLine() ?? string.Empty
                    );

                    if (!InputValidator.IsValidUsername(username))
                    {
                        Console.WriteLine("Invalid username.");
                        return;
                    }

                    Console.Write("New password: ");
                    string password = ReadPassword();

                    if (!InputValidator.IsValidPassword(password))
                    {
                        Console.WriteLine("Invalid password.");
                        return;
                    }

                    updated = vaultService.UpdateCredential(
                        index, service, username, password
                    );

                    break;
                }
        }

        securityLogger.Log(
            "CredentialUpdate",
            updated ? "Success" : "Failure"
        );

        Console.WriteLine(
            updated
                ? "Credential updated successfully."
                : "Credential not found or update failed."
        );
    }

    catch (VaultIntegrityException)
    {
        throw;
    }
    catch (Exception)
    {
        Console.WriteLine(
            "Unable to delete credential."
        );

        try
        {
            securityLogger.Log(
                "CredentialDelete",
                "Failure"
            );
        }
        catch (Exception)
        {
            // Logging failures must not reveal sensitive information.
        }
    }
}





static void DeleteCredential(
    VaultService vaultService,
    SecurityLogger securityLogger)
{
    try
    {
        List<CredentialSummary> credentials =
            vaultService.GetCredentialSummaries();

        if (credentials.Count == 0)
        {
            Console.WriteLine("No credentials stored.");
            return;
        }

        ListCredentials(vaultService);


        Console.Write("Credential number to delete (0 to go back): ");
        string input = Console.ReadLine() ?? string.Empty;

        if (input.Trim() == "0")
        {
            Console.WriteLine("Returning to main menu...");
            return;
        }


        if (!InputValidator.IsValidCredentialNumber(
            input, credentials.Count, out int index))
        {
            Console.WriteLine("Invalid credential number.");
            return;
        }

        CredentialSummary selected = credentials[index];

        Console.WriteLine();
        Console.WriteLine("Selected credential:");
        Console.WriteLine($"Service: {selected.Service}");
        Console.WriteLine($"Username: {selected.Username}");
        Console.WriteLine("Password: ********");

        Console.WriteLine();
        Console.Write("Are you sure you want to delete this credential? (y/n): ");

        string confirmation =
            (Console.ReadLine() ?? string.Empty).Trim();

        if (!confirmation.Equals(
            "y",
            StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Deletion cancelled.");
            return;
        }

        bool deleted = vaultService.DeleteCredential(index);

        securityLogger.Log(
            "CredentialDelete",
            deleted ? "Success" : "Failure"
        );

        Console.WriteLine(
            deleted
                ? "Credential deleted successfully."
                : "Credential not found."
        );
    }

    catch (VaultIntegrityException)
    {
        throw;
    }
    catch (Exception)
    {
        Console.WriteLine(
            "Unable to delete credential."
        );

        try
        {
            securityLogger.Log(
                "CredentialDelete",
                "Failure"
            );
        }
        catch (Exception)
        {
            // Logging failures must not reveal sensitive information.
        }
    }
}



static void CopyPassword(
    VaultService vaultService,
    SecurityLogger securityLogger)
{
    try
    {
        List<CredentialSummary> credentials =
            vaultService.GetCredentialSummaries();

        if (credentials.Count == 0)
        {
            Console.WriteLine("No credentials stored.");
            return;
        }

        ListCredentials(vaultService);


        Console.Write("Credential number to copy (0 to go back): ");
        string input = Console.ReadLine() ?? string.Empty;

        if (input.Trim() == "0")
        {
            Console.WriteLine("Returning to main menu...");
            return;
        }


        if (!InputValidator.IsValidCredentialNumber(
            input,
            credentials.Count,
            out int index))
        {
            Console.WriteLine("Invalid credential number.");
            return;
        }

        string? password =
            vaultService.GetPasswordForClipboard(index);

        if (password == null)
        {
            Console.WriteLine("Credential not found.");
            return;
        }

        ClipboardCleanup.CopyPassword(password);

        securityLogger.Log(
            "PasswordCopy",
            "Success"
        );

        Console.WriteLine(
            "Password copied. Clipboard will be cleared after 30 seconds."
        );
    }
    catch (VaultIntegrityException)
    {
        throw;
    }
    catch (Exception)
    {
        Console.WriteLine(
            "Unable to copy password."
        );

        securityLogger.Log(
            "PasswordCopy",
            "Failure"
        );
    }
}


static string ReadPassword()
{
    string password =
        string.Empty;

    while (true)
    {
        ConsoleKeyInfo key =
            Console.ReadKey(
                intercept: true
            );

        if (key.Key ==
            ConsoleKey.Enter)
        {
            Console.WriteLine();
            break;
        }

        if (key.Key ==
            ConsoleKey.Backspace)
        {
            if (password.Length > 0)
            {
                password =
                    password[..^1];
            }

            continue;
        }

        if (!char.IsControl(
                key.KeyChar))
        {
            password +=
                key.KeyChar;
        }
    }

    return password;
}