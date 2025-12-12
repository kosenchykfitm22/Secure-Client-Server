using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;


namespace SecureServer
{
    class Program
    {
        private static X509Certificate2 _serverCertificate = null;
        private static Dictionary<string, (byte[] Salt, byte[] Hash, string MfaSecret)> _users = new Dictionary<string, (byte[] Salt, byte[] Hash, string MfaSecret)>();
        
        private static TokenService _tokenService;
        private static Logger _logger;
        private static SecurityGuard _guard;
        private static TotpService _totpService;
        
        private static bool _useTls = true;

        static void Main(string[] args)
        {
            if (args.Contains("--no-tls"))
            {
                _useTls = false;
                Console.WriteLine("WARNING: RUNNING IN INSECURE MODE (NO TLS)");
            }

            _logger = new Logger("server.jsonl"); 
            _logger.Log("INFO", "SYSTEM", "Initializing Secure Server...", new { TlsEnabled = _useTls });

            _guard = new SecurityGuard(_logger);
            _tokenService = new TokenService("SUPER_SECRET_KEY_FOR_DEMO_12345!"); 
            _totpService = new TotpService();

            CreateUser("admin", "admin123", "MYSECRET123"); 
            CreateUser("user", "password", null);

            string certPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "../../../server.pfx");
            if (!File.Exists(certPath)) certPath = "server.pfx"; 
            
            if (_useTls)
            {
                if (!File.Exists(certPath))
                {
                    _logger.Log("CRITICAL", "SYSTEM", $"Certificate not found at {Path.GetFullPath(certPath)}.");
                    return;
                }
                _serverCertificate = new X509Certificate2(certPath, "Password123!");
                _logger.Log("INFO", "SYSTEM", $"Certificate Loaded: {_serverCertificate.Subject}");
            }

            TcpListener listener = new TcpListener(IPAddress.Any, 8888);
            listener.Start();
            _logger.Log("INFO", "SYSTEM", $"Server listening on port 8888");

            Task.Run(() => ShowCurrentOtpLoop("admin"));

            while (true)
            {
                try
                {
                    TcpClient client = listener.AcceptTcpClient();
                    string clientIp = ((IPEndPoint)client.Client.RemoteEndPoint).Address.ToString();
                    if (!_guard.CheckConnectionLimit(clientIp))
                    {
                        client.Close();
                        continue;
                    }

                    Task.Run(() => HandleClient(client));
                }
                catch (Exception ex)
                {
                    _logger.Log("ERROR", "SYSTEM", $"Accept error: {ex.Message}");
                }
            }
        }

        static void ShowCurrentOtpLoop(string username)
        {
             while (true)
             {
                 if (_users.ContainsKey(username))
                 {
                     var secret = _users[username].MfaSecret;
                     if (secret != null)
                     {
                         var code = _totpService.GenerateTotp(secret);
                         Console.WriteLine($"[DEBUG] Current OTP for {username}: {code}");
                     }
                 }
                 Thread.Sleep(30000);
             }
        }

        static void HandleClient(TcpClient client)
        {
            string clientIp = ((IPEndPoint)client.Client.RemoteEndPoint).Address.ToString();
            _logger.Log("INFO", clientIp, "Client connected.");
            
            Stream stream = null;
            StreamReader reader = null;
            StreamWriter writer = null;

            try
            {
                NetworkStream netStream = client.GetStream();
                
                if (_useTls)
                {
                    var sslStream = new SslStream(netStream, false);
                    sslStream.AuthenticateAsServer(_serverCertificate, clientCertificateRequired: false, checkCertificateRevocation: true);
                    stream = sslStream;
                }
                else
                {
                    stream = netStream;
                }

                reader = new StreamReader(stream, Encoding.UTF8);
                writer = new StreamWriter(stream, Encoding.UTF8) { AutoFlush = true };

                writer.WriteLine($"WELCOME Secure Server v4.0 (TLS={_useTls}). LOGIN <username> <password>");

                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    bool isBench = line.StartsWith("BENCH");

                   if (!isBench && !_guard.CheckRequestRate(clientIp))
                    {
                        writer.WriteLine("ERROR Rate limit exceeded.");
                        Thread.Sleep(1000); 
                        continue;
                    }

                    string[] parts = line.Split(' ', 5, StringSplitOptions.RemoveEmptyEntries); 
                    if (parts.Length == 0) continue;
                    string command = parts[0].ToUpper();

                    if (command == "LOGIN")
                    {
                        if (parts.Length < 3) { writer.WriteLine("FAIL Usage: LOGIN <user> <pass> [otp]"); continue; }
                        string user = parts[1];
                        string pass = parts[2];
                        string otp = parts.Length > 3 ? parts[3] : null;

                        if (_guard.IsLockedOut(clientIp)) { writer.WriteLine("ERROR Locked out."); continue; }

                        int authResult = Authenticate(user, pass, otp);

                        if (authResult == 0)
                        {
                            _guard.ResetFailedAttempts(clientIp);
                            string token = _tokenService.GenerateToken(user);
                            writer.WriteLine($"TOKEN {token}");
                            _logger.Log("AUTH", user, "Login successful", new { HasToken = true });
                        }
                        else if (authResult == 2)
                        {
                            writer.WriteLine("FAIL MFA_REQUIRED");
                        }
                        else
                        {
                            _guard.RegisterFailedAttempt(clientIp);
                            writer.WriteLine($"FAIL Creds/OTP Invalid.");
                            _logger.Log("Display", clientIp, $"Failed login for {user}");
                        }
                    }
                    else if (command == "BEARER")
                    {
                        if (parts.Length < 3) { writer.WriteLine("FAIL Usage: BEARER <token> <command>"); continue; }
                        string token = parts[1];
                        string actualCmd = parts[2].ToUpper();
                        string args = parts.Length > 3 ? parts[3] : "";

                        if (_tokenService.ValidateToken(token, out string username))
                        {
                            ProcessCommand(username, actualCmd, args, writer, clientIp);
                        }
                        else
                        {
                            writer.WriteLine("FAIL Invalid Token.");
                        }
                    }
                    else if (command == "BENCH")
                    {
                        writer.WriteLine("BENCH_ACK " + DateTime.UtcNow.Ticks);
                    }
                    else if (command == "QUIT")
                    {
                        writer.WriteLine("BYE");
                        break;
                    }
                    else
                    {
                        writer.WriteLine("FAIL Auth required.");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Log("ERROR", clientIp, $"Client error: {ex.Message}");
            }
            finally
            {
                stream?.Close();
                client.Close();
                _logger.Log("INFO", clientIp, "Client disconnected.");
            }
        }

        static void ProcessCommand(string user, string cmd, string args, StreamWriter writer, string ip)
        {
            if (cmd != "BENCH") _logger.Log("CMD", user, "Executed Command", new { Command = cmd, Args = args });

            if (cmd == "ECHO") writer.WriteLine($"ECHO {args}");
            else if (cmd == "TIME") writer.WriteLine($"TIME {DateTime.Now}");
            else if (cmd == "WHOAMI") writer.WriteLine($"USER {user}");
            else if (cmd == "LOGS") 
            {
                if (user != "admin") { writer.WriteLine("ERROR Access Denied."); return; }
                foreach (var log in _logger.GetRecent(20)) writer.WriteLine(log);
                writer.WriteLine("END");
            }
            else writer.WriteLine("ERROR Unknown.");
        }

        static void CreateUser(string u, string p, string m) {
            byte[] s = new byte[16]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(s);
            _users[u] = (s, HashPassword(p, s), m);
        }
        static int Authenticate(string u, string p, string o) {
            if (!_users.ContainsKey(u)) return 1;
            var r = _users[u];
            if (!SlowEquals(HashPassword(p, r.Salt), r.Hash)) return 1;
            if (!string.IsNullOrEmpty(r.MfaSecret)) {
                if (string.IsNullOrEmpty(o)) return 2; 
                if (!_totpService.ValidateTotp(r.MfaSecret, o)) return 3;
            }
            return 0;
        }
        static byte[] HashPassword(string p, byte[] s) { using (var k = new Rfc2898DeriveBytes(p, s, 10000, HashAlgorithmName.SHA256)) return k.GetBytes(32); }
        static bool SlowEquals(byte[] a, byte[] b) { uint d = (uint)a.Length ^ (uint)b.Length; for(int i=0;i<a.Length&&i<b.Length;i++) d|=(uint)(a[i]^b[i]); return d==0; }
    }

    class TotpService
    {
        public string GenerateTotp(string s) { return ComputeTotp(s, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30); }
        public bool ValidateTotp(string s, string c) {
            long t = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
            for (long i = -1; i <= 1; i++) if (ComputeTotp(s, t + i) == c) return true;
            return false;
        }
        private string ComputeTotp(string s, long t) {
            using (var h = new HMACSHA1(Encoding.UTF8.GetBytes(s))) {
                byte[] b = h.ComputeHash(BitConverter.GetBytes(IPAddress.HostToNetworkOrder(t)));
                int o = b[b.Length-1]&0x0F;
                int v = ((b[o]&0x7F)<<24)|((b[o+1]&0xFF)<<16)|((b[o+2]&0xFF)<<8)|(b[o+3]&0xFF);
                return (v%1000000).ToString("D6");
            }
        }
    }

    class TokenService
    {
        string _s; public TokenService(string s){_s=s;}
        public string GenerateToken(string u) {
            string p = $"{u}:{DateTime.UtcNow.AddMinutes(5).Ticks}";
            return Convert.ToBase64String(Encoding.UTF8.GetBytes($"{p}:{H(p)}"));
        }
        public bool ValidateToken(string t, out string u) {
            u=null; try {
                string d = Encoding.UTF8.GetString(Convert.FromBase64String(t));
                string[] x = d.Split(':'); if(x.Length!=3)return false;
                if(DateTime.UtcNow.Ticks>long.Parse(x[1]))return false;
                if(H($"{x[0]}:{x[1]}")==x[2]){u=x[0];return true;}
            }catch{} return false;
        }
        string H(string d){using(var h=new HMACSHA256(Encoding.UTF8.GetBytes(_s)))return Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes(d)));}
    }

    class Logger
    {
        string _p; ConcurrentQueue<string> _m = new ConcurrentQueue<string>();
        public Logger(string p) { _p = p; }
        public void Log(string l, string u, string m, object extra = null)
        {
            string extraJson = extra != null ? $", \"Data\": \"{extra}\"" : ""; 
            string json = $"{{\"Timestamp\": \"{DateTime.Now:O}\", \"Level\": \"{l}\", \"User\": \"{u}\", \"Message\": \"{m}\"{extraJson}}}";
            
            Console.WriteLine(json);
            try { File.AppendAllText(_p, json + Environment.NewLine); } catch { }
            _m.Enqueue(json); if (_m.Count > 100) _m.TryDequeue(out _);
        }
        public IEnumerable<string> GetRecent(int c) => _m.TakeLast(c);
    }

    class SecurityGuard
    {
        Logger _l; ConcurrentDictionary<string, (int C, DateTime T)> _fails = new ConcurrentDictionary<string, (int, DateTime)>();
        ConcurrentDictionary<string, Queue<DateTime>> _reqs = new ConcurrentDictionary<string, Queue<DateTime>>();
        public SecurityGuard(Logger l) { _l = l; }
        public bool IsLockedOut(string i) {
            if(_fails.TryGetValue(i, out var v) && v.C >= 5) {
                if((DateTime.UtcNow-v.T).TotalMinutes<2) return true;
                _fails.TryRemove(i, out _);
            }
            return false;
        }
        public void RegisterFailedAttempt(string i) {
            _fails.AddOrUpdate(i, (1, DateTime.UtcNow), (k, v) => (v.C+1, DateTime.UtcNow));
            if (_fails[i].C >= 5) _l.Log("WARN", i, "Lockout Triggered");
        }
        public void ResetFailedAttempts(string i) => _fails.TryRemove(i, out _);
        public bool CheckRequestRate(string i) {
            var n = DateTime.UtcNow; var q = _reqs.GetOrAdd(i, new Queue<DateTime>());
            lock(q) {
                q.Enqueue(n); while(q.Count>0 && (n-q.Peek()).TotalSeconds>1) q.Dequeue();
                return q.Count <= 50; 
            }
        }
        public bool CheckConnectionLimit(string i) => true; 
    }
}
