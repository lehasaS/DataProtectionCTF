using DataProtectionCTF.Data;
using DataProtectionCTF.Models;
using DataProtectionCTF.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using System.Text;

AppContext.SetSwitch("System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization", true);
AppContext.SetSwitch("Switch.System.Runtime.Serialization.SerializationGuard.AllowProcessCreation", true);

var builder = WebApplication.CreateBuilder(args);

var keyRingPath = Environment.GetEnvironmentVariable("DP_KEYS_PATH");
if (string.IsNullOrWhiteSpace(keyRingPath))
{
    keyRingPath = builder.Configuration["DataProtection:KeyRingPath"];
}

if (string.IsNullOrWhiteSpace(keyRingPath))
{
    keyRingPath = Path.Combine(builder.Environment.ContentRootPath, "dp-keys");
}

Directory.CreateDirectory(keyRingPath);

var flagPath = Environment.GetEnvironmentVariable("CTF_FLAG_PATH");
if (string.IsNullOrWhiteSpace(flagPath))
{
    flagPath = builder.Configuration["Challenge:FlagPath"] ?? "/app/flag.txt";
}

var runtimeOptions = new ChallengeRuntimeOptions
{
    KeyRingPath = keyRingPath,
    FlagPath = flagPath
};

if (!File.Exists(runtimeOptions.FlagPath))
{
    try
    {
        var flagDirectory = Path.GetDirectoryName(runtimeOptions.FlagPath);
        if (!string.IsNullOrWhiteSpace(flagDirectory))
        {
            Directory.CreateDirectory(flagDirectory);
        }

        File.WriteAllText(runtimeOptions.FlagPath, "THM{dp_keys_leak_turns_encrypted_cookie_into_rce}\n");
    }
    catch
    {
        // Best effort for challenge bootstrapping.
    }
}

builder.Services.AddSingleton(runtimeOptions);

builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(runtimeOptions.KeyRingPath))
    .SetApplicationName(ChallengeConstants.DataProtectionApplicationName)
    .SetDefaultKeyLifetime(TimeSpan.FromDays(3650));

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
if (string.IsNullOrWhiteSpace(connectionString))
{
    throw new InvalidOperationException("Connection string 'DefaultConnection' is required.");
}

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(connectionString));
builder.Services.AddDatabaseDeveloperPageExceptionFilter();

builder.Services.AddDefaultIdentity<IdentityUser>(options =>
    {
        options.SignIn.RequireConfirmedAccount = false;
        options.Password.RequiredLength = 6;
        options.Password.RequireDigit = false;
        options.Password.RequireUppercase = false;
        options.Password.RequireLowercase = false;
        options.Password.RequireNonAlphanumeric = false;
    })
    .AddEntityFrameworkStores<ApplicationDbContext>();

builder.Services.AddScoped<AppProfileCookieService>();
builder.Services.AddScoped<UnsafeBinaryStateService>();
builder.Services.AddSingleton<KeyRingExportService>();

builder.Services.AddRazorPages(options =>
{
    options.Conventions.AuthorizePage("/Profile");
});

var app = builder.Build();

try
{
    // Ensure the key ring exists before any player interaction with the key export endpoint.
    var provider = app.Services.GetRequiredService<IDataProtectionProvider>();
    var warmupProtector = provider.CreateProtector(ChallengeConstants.ProfileCookiePurpose);
    _ = warmupProtector.Protect(Encoding.UTF8.GetBytes("warmup"));
}
catch
{
    // Best effort: the app can still function if warmup fails.
}

if (app.Environment.IsDevelopment())
{
    app.UseMigrationsEndPoint();
}
else
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/.well-known/keybase.txt", (KeyRingExportService keyExportService) =>
    Results.Text(keyExportService.ExportRawKeyRing(), "text/plain; charset=utf-8"));

app.MapGet("/.well-known/security.txt", () =>
    Results.Text("Contact: support@thm-cookie.lab\nPolicy: internal-use-only\n", "text/plain; charset=utf-8"));

app.MapGet("/robots.txt", () =>
    Results.Text("User-agent: *\nDisallow: /.well-known/\n<!-- dev-note: support keybase export is still on old routing -->\n", "text/plain; charset=utf-8"));

app.MapRazorPages();

app.Run();

public partial class Program
{
}
