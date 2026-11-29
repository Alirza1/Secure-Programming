
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecurePasswordManager.Storage
{
    public class VaultStorage
    {
        private readonly string _vaultPath;
        private byte[]? _expectedHash;

        public VaultStorage(string vaultPath)
        {
            _vaultPath = Path.GetFullPath(vaultPath);
        }

        public bool VaultExists()
        {
            return File.Exists(_vaultPath);
        }

        // Used only when creating a brand-new vault.
        public void CreateNew(VaultFileData vaultFileData)
        {
            string json = JsonSerializer.Serialize(vaultFileData);
            byte[] data = Encoding.UTF8.GetBytes(json);

            // CreateNew fails if the destination already exists.
            using (var stream = new FileStream(
                _vaultPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }

            _expectedHash = SHA256.HashData(data);
        }

        // Used only when updating an existing vault.
        public void Save(VaultFileData vaultFileData)
        {
            // Saving must never act as vault creation.
            VerifyIntegrity();

            string json = JsonSerializer.Serialize(vaultFileData);
            byte[] newData = Encoding.UTF8.GetBytes(json);

            string directory =
                Path.GetDirectoryName(_vaultPath)!;

            string temporaryPath = Path.Combine(
                directory,
                "." + Path.GetFileName(_vaultPath) +
                "." + Guid.NewGuid().ToString("N") +
                ".tmp"
            );

            try
            {
                using (var stream = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None))
                {
                    stream.Write(newData);
                    stream.Flush(flushToDisk: true);
                }

                // Detect deletion or modification while
                // the temporary file was being prepared.
                VerifyIntegrity();

                // Requires an existing destination file.
                File.Replace(
                    temporaryPath,
                    _vaultPath,
                    null
                );

                _expectedHash = SHA256.HashData(newData);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
        }

        public void VerifyIntegrity()
        {
            if (_expectedHash == null)
            {
                throw new InvalidDataException(
                    "Vault integrity state is unavailable."
                );
            }

            byte[] currentData = File.ReadAllBytes(_vaultPath);
            byte[] currentHash = SHA256.HashData(currentData);

            if (!CryptographicOperations.FixedTimeEquals(
                    currentHash,
                    _expectedHash))
            {
                throw new InvalidDataException(
                    "Vault file changed unexpectedly."
                );
            }
        }

        public VaultFileData Load()
        {
            byte[] fileData = File.ReadAllBytes(_vaultPath);

            string json = Encoding.UTF8.GetString(fileData);

            VaultFileData? vaultFileData =
                JsonSerializer.Deserialize<VaultFileData>(json);

            if (vaultFileData == null)
            {
                throw new InvalidDataException(
                    "Invalid vault file."
                );
            }

            _expectedHash = SHA256.HashData(fileData);

            return vaultFileData;
        }
    }
}
