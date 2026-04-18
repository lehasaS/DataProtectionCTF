using System.ComponentModel.DataAnnotations;
using DataProtectionCTF.Models;
using DataProtectionCTF.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace DataProtectionCTF.Pages;

[Authorize]
public class ProfileModel : PageModel
{
    private readonly UserManager<IdentityUser> _userManager;
    private readonly AppProfileCookieService _profileCookieService;
    private readonly UnsafeBinaryStateService _unsafeBinaryStateService;

    public ProfileModel(
        UserManager<IdentityUser> userManager,
        AppProfileCookieService profileCookieService,
        UnsafeBinaryStateService unsafeBinaryStateService)
    {
        _userManager = userManager;
        _profileCookieService = profileCookieService;
        _unsafeBinaryStateService = unsafeBinaryStateService;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Username { get; private set; } = string.Empty;

    public UnsafeStateExecutionResult StateResult { get; private set; } = new();

    public string ResolvedTypeDisplay { get; private set; } = "(none)";

    public string ProfileCookiePreview { get; private set; } = "(not present)";

    [TempData]
    public string? StatusMessage { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
        {
            return Challenge();
        }

        Username = user.UserName ?? "operator";

        var readResult = _profileCookieService.TryRead(Request);
        ProfileCookieEnvelope? envelope = null;
        var issuedNewCookie = false;
        var corruptCookie = false;

        if (readResult.Status == ProfileCookieReadStatus.Missing)
        {
            envelope = _profileCookieService.CreateDefaultEnvelope(user.Id, Username);
            _profileCookieService.Write(Response, envelope);
            StatusMessage = "A default profile cookie was issued for this account.";
            issuedNewCookie = true;
        }
        else if (readResult.Status == ProfileCookieReadStatus.Corrupt)
        {
            StatusMessage = "Profile settings corrupted. Support may need key export.";
            StateResult = new UnsafeStateExecutionResult
            {
                Message = string.IsNullOrWhiteSpace(readResult.ErrorDetail)
                    ? "App.Profile cookie read/unprotect failed."
                    : readResult.ErrorDetail,
                DeserializedType = "(cookie-read-failed)"
            };
            corruptCookie = true;
        }
        else
        {
            envelope = readResult.Envelope;
        }

        if (envelope is null)
        {
            Input.Theme = "crt";
            Input.Layout = "compact";
            if (!corruptCookie)
            {
                StateResult = new UnsafeStateExecutionResult
                {
                    Message = "Profile cookie data is unavailable.",
                    DeserializedType = "(none)"
                };
            }
            ResolvedTypeDisplay = FormatTypeDisplay(StateResult.DeserializedType);
            PopulateCookiePreview();
            return Page();
        }

        Input.Theme = envelope.Theme;
        StateResult = _unsafeBinaryStateService.EvaluateBlob(envelope.BlobBase64);
        ResolvedTypeDisplay = FormatTypeDisplay(StateResult.DeserializedType);
        Input.Layout = NormalizeLayout(StateResult.Layout);
        PopulateCookiePreview(issuedNewCookie);

        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null)
        {
            return Challenge();
        }

        if (!ModelState.IsValid)
        {
            Username = user.UserName ?? "operator";
            return Page();
        }

        var theme = NormalizeTheme(Input.Theme);
        var layout = NormalizeLayout(Input.Layout);

        var envelope = _profileCookieService.CreateDefaultEnvelope(
            user.Id,
            user.UserName ?? "operator",
            theme,
            layout);

        _profileCookieService.Write(Response, envelope);
        TempData[nameof(StatusMessage)] = "Profile settings were saved and App.Profile was refreshed.";

        return RedirectToPage();
    }

    private void PopulateCookiePreview(bool issuedNewCookie = false)
    {
        if (issuedNewCookie)
        {
            ProfileCookiePreview = "(new cookie issued in response)";
            return;
        }

        if (!Request.Cookies.TryGetValue(ChallengeConstants.ProfileCookieName, out var rawCookie) ||
            string.IsNullOrWhiteSpace(rawCookie))
        {
            ProfileCookiePreview = "(not present)";
            return;
        }

        ProfileCookiePreview = rawCookie.Length > 72 ? rawCookie[..72] + "..." : rawCookie;
    }

    private static string NormalizeTheme(string? rawTheme)
    {
        return rawTheme?.Trim().ToLowerInvariant() switch
        {
            "amber" => "amber",
            "matrix" => "matrix",
            _ => "crt"
        };
    }

    private static string NormalizeLayout(string? rawLayout)
    {
        return rawLayout?.Trim().ToLowerInvariant() switch
        {
            "wide" => "wide",
            "stacked" => "stacked",
            _ => "compact"
        };
    }

    private static string FormatTypeDisplay(string? rawType)
    {
        if (string.IsNullOrWhiteSpace(rawType))
        {
            return "(none)";
        }

        var primary = rawType.Split(',', 2, StringSplitOptions.TrimEntries)[0];
        return string.IsNullOrWhiteSpace(primary) ? rawType : primary;
    }

    public sealed class InputModel
    {
        [Required]
        [StringLength(24)]
        public string Theme { get; set; } = "crt";

        [Required]
        [StringLength(24)]
        public string Layout { get; set; } = "compact";
    }
}
