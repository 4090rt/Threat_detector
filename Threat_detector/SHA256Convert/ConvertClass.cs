using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Threat_detector.SHA256Convert
{
    public class ConvertClass
    {
        private readonly ILogger<ConvertClass> _logger;

        public async Task<string> HashMethod(ReadOnlyMemory<byte> filebytes)
        {
            if (filebytes.Length == 0 || filebytes.IsEmpty)
                return string.Empty;
            try
            {
                var sha256 = SHA256.Create();
                byte[] computeHash = sha256.ComputeHash(filebytes.ToArray());

                string sha256hex = Convert.ToHexString(computeHash).ToLowerInvariant();
                return sha256hex;
            }
            catch (Exception ex)
            {
                _logger.LogError($"❌ Исключение: {ex.Message}\n📚 StackTrace: {ex.StackTrace}\n📎 Внутреннее исключение: {ex.InnerException?.Message ?? "Нет"}");
                return string.Empty;
            }
        }
    }
}
