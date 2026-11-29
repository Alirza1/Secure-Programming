namespace SecurePasswordManager.Storage
{
    public sealed class VaultIntegrityException : Exception
    {
        public VaultIntegrityException(
            string message,
            Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
