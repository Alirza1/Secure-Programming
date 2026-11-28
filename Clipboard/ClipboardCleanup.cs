
using TextCopy;

namespace SecurePasswordManager.Clipboard
{
    public static class ClipboardCleanup
    {
        private static readonly object Sync = new();

        private static string? _lastCopiedPassword;
        private static int _generation;

        private static readonly TimeSpan ClearDelay =
            TimeSpan.FromSeconds(30);

        public static void CopyPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
            {
                throw new ArgumentException(
                    "Password cannot be empty."
                );
            }

            int generation;

            lock (Sync)
            {
                ClipboardService.SetText(password);

                _lastCopiedPassword = password;
                generation = ++_generation;
            }

            // Start the cleanup countdown without
            // blocking the console menu.
            _ = ClearAfterDelayAsync(generation);
        }

        private static async Task ClearAfterDelayAsync(
            int generation)
        {
            await Task.Delay(ClearDelay);

            lock (Sync)
            {
                // A newer password was copied,
                // or the clipboard was already cleaned.
                if (generation != _generation)
                    return;

                ClearIfUnchangedInternal();
            }
        }

        public static void ClearIfUnchanged()
        {
            lock (Sync)
            {
                ClearIfUnchangedInternal();
            }
        }

        private static void ClearIfUnchangedInternal()
        {
            try
            {
                if (_lastCopiedPassword == null)
                    return;

                string? currentText =
                    ClipboardService.GetText();

                // Do not erase unrelated clipboard text.
                if (currentText == _lastCopiedPassword)
                {
                    ClipboardService.SetText(
                        string.Empty
                    );
                }
            }
            catch (Exception)
            {
                // Clipboard may be unavailable.
                // Do not expose sensitive information.
            }
            finally
            {
                _lastCopiedPassword = null;
                _generation++;
            }
        }
    }
}
