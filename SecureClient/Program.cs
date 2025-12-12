using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SecureClient
{
    class Program
    {
        static void Main(string[] args)
        {
            bool useTls = !args.Contains("--no-tls");
            bool benchmark = args.Contains("--bench");

            string serverIp = "127.0.0.1";
            int port = 8888;
            string serverName = "SecureServerCert";

            Console.WriteLine($"Connecting to {serverIp}:{port} (TLS={useTls})...");

            try
            {
                using (TcpClient client = new TcpClient(serverIp, port))
                {
                    Stream stream = client.GetStream();
                    if (useTls)
                    {
                        var sslStream = new SslStream(stream, false, new RemoteCertificateValidationCallback(ValidateServerCertificate), null);
                        sslStream.AuthenticateAsClient(serverName);
                        stream = sslStream;
                    }

                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    using (StreamWriter writer = new StreamWriter(stream, Encoding.UTF8) { AutoFlush = true })
                    {
                        Console.WriteLine($"SERVER: {reader.ReadLine()}");

                        if (benchmark)
                        {
                            RunBenchmark(writer, reader);
                            return;
                        }

                        string currentToken = null;
                        while (true)
                        {
                            Console.Write(currentToken == null ? "CLIENT> " : "CLIENT (Auth)> ");
                            string input = Console.ReadLine();
                            if (string.IsNullOrWhiteSpace(input)) continue;

                            string cmdToSend = input;
                            bool isLogin = input.StartsWith("LOGIN");

                            if (currentToken != null && !isLogin && !input.StartsWith("QUIT"))
                            {
                                cmdToSend = $"BEARER {currentToken} {input}";
                            }

                            writer.WriteLine(cmdToSend);

                            string response = reader.ReadLine();
                            if (response == null) break;

                            if (response.Contains("MFA_REQUIRED") && isLogin)
                            {
                                Console.Write("Enter OTP: ");
                                string code = Console.ReadLine();
                                writer.WriteLine($"{input} {code}");
                                response = reader.ReadLine();
                            }

                            if (response != null)
                            {
                                if (response.StartsWith("TOKEN"))
                                {
                                    currentToken = response.Substring(6).Trim();
                                    Console.WriteLine($"System: Token stored.");
                                }
                                else
                                {
                                    Console.WriteLine($"SERVER: {response}");
                                }
                            }

                            if (input.Trim().ToUpper() == "QUIT") break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
        }

        static void RunBenchmark(StreamWriter writer, StreamReader reader)
        {
            Console.WriteLine("Starting Benchmark (1000 requests)...");
            var sw = Stopwatch.StartNew();
            int count = 1000;

            for (int i = 0; i < count; i++)
            {
                writer.WriteLine("BENCH");
                reader.ReadLine();
            }

            sw.Stop();
            Console.WriteLine($"Benchmark Complete.");
            Console.WriteLine($"Total Time: {sw.ElapsedMilliseconds} ms");
            Console.WriteLine($"Avg RTT: {sw.ElapsedMilliseconds / (double)count} ms");
            Console.WriteLine($"Throughput: {count / sw.Elapsed.TotalSeconds:F2} req/sec");
        }

        public static bool ValidateServerCertificate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors)
        {
            return true;
        }
    }
}
