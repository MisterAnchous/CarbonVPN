using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Portable authenticated encryption (PBKDF2-HMAC-SHA256 + AES-256-GCM + optional GZip)
/// for cloud backups transferred between Windows machines via WebDAV.
/// </summary>
public static class CloudBackupCrypto
{
    public const int MinPasswordLength = 6;
    public const int MaxPasswordLength = 256;
    public const int DefaultIterations = 600_000;
    public const int MinIterations = 100_000;
    public const int MaxIterations = 2_000_000;
    public const int MaxPlaintextBytes = 8 * 1024 * 1024;
    public const int MaxEncryptedBytes = MaxPlaintextBytes + 64 * 1024;

    private static readonly byte[] Magic = "CVPNENC\0"u8.ToArray();
    private const byte FormatVersion = 1;
    private const byte KdfPbkdf2Sha256 = 1;
    private const byte CipherAes256Gcm = 1;
    private const byte FlagGzip = 0x01;

    private const int MagicOffset = 0;
    private const int VersionOffset = 8;
    private const int KdfOffset = 9;
    private const int CipherOffset = 10;
    private const int FlagsOffset = 11;
    private const int IterationsOffset = 12;
    private const int SaltOffset = 16;
    private const int SaltSize = 16;
    private const int NonceOffset = 32;
    private const int NonceSize = 12;
    private const int HeaderSize = 44;
    private const int TagSize = 16;
    private const int KeySize = 32;

    public static void ValidatePassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.passwordRequired"));
        }

        if (password.Length < MinPasswordLength)
        {
            throw new InvalidDataException(AppLocalization.F("cloud.crypto.passwordTooShort", MinPasswordLength));
        }

        if (password.Length > MaxPasswordLength || password.Any(char.IsControl))
        {
            throw new InvalidDataException(AppLocalization.F("cloud.crypto.passwordTooLong", MaxPasswordLength));
        }
    }

    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, string password, int iterations = DefaultIterations)
    {
        ValidatePassword(password);
        if (plaintext.Length is <= 0 or > MaxPlaintextBytes)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.sizeNotSupported"));
        }

        if (iterations is < MinIterations or > MaxIterations)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations));
        }

        byte[] compressed = CompressGzip(plaintext);
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] key = new byte[KeySize];
        try
        {
            byte[] output = new byte[HeaderSize + TagSize + compressed.Length];
            Span<byte> header = output.AsSpan(0, HeaderSize);
            Magic.CopyTo(header[MagicOffset..]);
            header[VersionOffset] = FormatVersion;
            header[KdfOffset] = KdfPbkdf2Sha256;
            header[CipherOffset] = CipherAes256Gcm;
            header[FlagsOffset] = FlagGzip;
            BinaryPrimitives.WriteUInt32BigEndian(header.Slice(IterationsOffset, 4), (uint)iterations);

            Span<byte> salt = header.Slice(SaltOffset, SaltSize);
            Span<byte> nonce = header.Slice(NonceOffset, NonceSize);
            RandomNumberGenerator.Fill(salt);
            RandomNumberGenerator.Fill(nonce);

            Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, key, iterations, HashAlgorithmName.SHA256);

            Span<byte> tag = output.AsSpan(HeaderSize, TagSize);
            Span<byte> ciphertext = output.AsSpan(HeaderSize + TagSize, compressed.Length);

            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, compressed, ciphertext, tag, associatedData: header);

            if (output.Length > MaxEncryptedBytes)
            {
                throw new InvalidDataException(AppLocalization.T("cloud.crypto.encryptedTooLarge"));
            }

            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(compressed);
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> encrypted, string password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.decryptPasswordRequired"));
        }

        if (encrypted.Length is < HeaderSize + TagSize + 1 or > MaxEncryptedBytes)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.invalidEncryptedFile"));
        }

        ReadOnlySpan<byte> header = encrypted[..HeaderSize];
        if (!header[..Magic.Length].SequenceEqual(Magic))
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.invalidEncryptedFile"));
        }

        if (header[VersionOffset] != FormatVersion ||
            header[KdfOffset] != KdfPbkdf2Sha256 ||
            header[CipherOffset] != CipherAes256Gcm)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.unsupportedVersion"));
        }

        byte flags = header[FlagsOffset];
        if ((flags & ~FlagGzip) != 0)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.unsupportedFormat"));
        }

        uint rawIterations = BinaryPrimitives.ReadUInt32BigEndian(header.Slice(IterationsOffset, 4));
        if (rawIterations is < MinIterations or > MaxIterations)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.corruptedParams"));
        }

        ReadOnlySpan<byte> salt = header.Slice(SaltOffset, SaltSize);
        ReadOnlySpan<byte> nonce = header.Slice(NonceOffset, NonceSize);
        ReadOnlySpan<byte> tag = encrypted.Slice(HeaderSize, TagSize);
        ReadOnlySpan<byte> ciphertext = encrypted[(HeaderSize + TagSize)..];

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[] key = new byte[KeySize];
        byte[] decryptedPayload = new byte[ciphertext.Length];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, key, (int)rawIterations, HashAlgorithmName.SHA256);

            using var aes = new AesGcm(key, TagSize);
            try
            {
                aes.Decrypt(nonce, ciphertext, tag, decryptedPayload, associatedData: header);
            }
            catch (CryptographicException)
            {
                throw new InvalidDataException(AppLocalization.T("cloud.crypto.decryptFailed"));
            }

            if ((flags & FlagGzip) != 0)
            {
                return DecompressGzipBounded(decryptedPayload);
            }

            if (decryptedPayload.Length > MaxPlaintextBytes)
            {
                throw new InvalidDataException(AppLocalization.T("cloud.crypto.backupTooLarge"));
            }

            byte[] result = decryptedPayload.ToArray();
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(decryptedPayload);
        }
    }

    private static byte[] CompressGzip(ReadOnlySpan<byte> input)
    {
        using var output = new MemoryStream(Math.Min(input.Length, 64 * 1024));
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(input);
        }

        return output.ToArray();
    }

    private static byte[] DecompressGzipBounded(byte[] compressed)
    {
        try
        {
            using var input = new MemoryStream(compressed, writable: false);
            using var gzip = new GZipStream(input, CompressionMode.Decompress, leaveOpen: false);
            using var output = new MemoryStream();
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            try
            {
                while (true)
                {
                    int read = gzip.Read(buffer, 0, buffer.Length);
                    if (read == 0)
                    {
                        break;
                    }

                    total += read;
                    if (total > MaxPlaintextBytes)
                    {
                        throw new InvalidDataException(AppLocalization.T("cloud.crypto.unpackedTooLarge"));
                    }

                    output.Write(buffer, 0, read);
                }

                if (total == 0)
                {
                    throw new InvalidDataException(AppLocalization.T("cloud.crypto.emptyOrCorrupted"));
                }

                return output.ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new InvalidDataException(AppLocalization.T("cloud.crypto.decompressFailed"));
        }
    }
}
