using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureJwtApi.Data;
using SecureJwtApi.Models;
using SecureJwtApi.Services;
using System.Security.Claims;

namespace SecureJwtApi.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager;
    private readonly ITokenService _tokenService;
    private readonly ApplicationDbContext _context;

    public AuthController(
        UserManager<ApplicationUser> userManager,
        RoleManager<IdentityRole> roleManager,
        ITokenService tokenService,
        ApplicationDbContext context)
    {
        _userManager = userManager;
        _roleManager = roleManager;
        _tokenService = tokenService;
        _context = context;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterModel model)
    {
        // Check if user exists
        var existingUser = await _userManager.FindByNameAsync(model.Username);
        if (existingUser != null)
            return BadRequest(new { message = "Username already exists" });

        existingUser = await _userManager.FindByEmailAsync(model.Email);
        if (existingUser != null)
            return BadRequest(new { message = "Email already exists" });

        // Create user
        var user = new ApplicationUser
        {
            UserName = model.Username,
            Email = model.Email,
            FirstName = model.FirstName,
            LastName = model.LastName,
            EmailConfirmed = true // Set to false if you implement email verification
        };

        var result = await _userManager.CreateAsync(user, model.Password);

        if (!result.Succeeded)
        {
            return BadRequest(new
            {
                message = "User registration failed",
                errors = result.Errors.Select(e => e.Description)
            });
        }

        // Assign default "User" role
        if (!await _roleManager.RoleExistsAsync("User"))
            await _roleManager.CreateAsync(new IdentityRole("User"));

        await _userManager.AddToRoleAsync(user, "User");

        return Ok(new { message = "User registered successfully" });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginModel model)
    {
        // Find user by username or email
        var user = await _userManager.FindByNameAsync(model.UsernameOrEmail) ??
                   await _userManager.FindByEmailAsync(model.UsernameOrEmail);

        if (user == null || !await _userManager.CheckPasswordAsync(user, model.Password))
        {
            return Unauthorized(new { message = "Invalid credentials" });
        }

        // Get user roles
        var roles = await _userManager.GetRolesAsync(user);

        // Generate access token
        var accessToken = _tokenService.GenerateAccessToken(user, roles);

        // Generate refresh token
        var refreshToken = _tokenService.GenerateRefreshToken(GetIpAddress());

        // Save refresh token to database
        user.RefreshTokens ??= new List<RefreshToken>();
        user.RefreshTokens.Add(refreshToken);

        // Remove old refresh tokens
        RemoveOldRefreshTokens(user);

        await _context.SaveChangesAsync();

        // Set refresh token in HTTP-only cookie
        SetRefreshTokenCookie(refreshToken.Token);

        return Ok(new AuthResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = 15 * 60, // 15 minutes in seconds
            Username = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = roles.ToList()
        });
    }

    [HttpPost("refresh-token")]
    public async Task<IActionResult> RefreshToken()
    {
        var refreshToken = Request.Cookies["refreshToken"];

        if (string.IsNullOrEmpty(refreshToken))
            return Unauthorized(new { message = "Refresh token is required" });

        var user = await _context.Users
            .Include(u => u.RefreshTokens)
            .FirstOrDefaultAsync(u => u.RefreshTokens!.Any(t => t.Token == refreshToken));

        if (user == null)
            return Unauthorized(new { message = "Invalid refresh token" });

        var storedToken = user.RefreshTokens?.FirstOrDefault(t => t.Token == refreshToken);

        if (storedToken == null || !storedToken.IsActive)
            return Unauthorized(new { message = "Invalid or expired refresh token" });

        // Revoke current refresh token
        storedToken.RevokedAt = DateTime.UtcNow;
        storedToken.RevokedByIp = GetIpAddress();

        // Generate new tokens
        var newRefreshToken = _tokenService.GenerateRefreshToken(GetIpAddress());
        storedToken.ReplacedByToken = newRefreshToken.Token;

        user.RefreshTokens.Add(newRefreshToken);
        RemoveOldRefreshTokens(user);

        await _context.SaveChangesAsync();

        // Get user roles
        var roles = await _userManager.GetRolesAsync(user);

        // Generate new access token
        var accessToken = _tokenService.GenerateAccessToken(user, roles);

        // Set new refresh token cookie
        SetRefreshTokenCookie(newRefreshToken.Token);

        return Ok(new AuthResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = 15 * 60,
            Username = user.UserName ?? string.Empty,
            Email = user.Email ?? string.Empty,
            Roles = roles.ToList()
        });
    }

    [Authorize]
    [HttpPost("revoke-token")]
    public async Task<IActionResult> RevokeToken()
    {
        var refreshToken = Request.Cookies["refreshToken"];

        if (string.IsNullOrEmpty(refreshToken))
            return BadRequest(new { message = "Refresh token is required" });

        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var user = await _context.Users
            .Include(u => u.RefreshTokens)
            .FirstOrDefaultAsync(u => u.Id == userId);

        if (user == null)
            return NotFound(new { message = "User not found" });

        var token = user.RefreshTokens?.FirstOrDefault(t => t.Token == refreshToken);

        if (token == null || !token.IsActive)
            return BadRequest(new { message = "Invalid refresh token" });

        // Revoke token
        token.RevokedAt = DateTime.UtcNow;
        token.RevokedByIp = GetIpAddress();
        token.ReasonRevoked = "Revoked by user";

        await _context.SaveChangesAsync();

        return Ok(new { message = "Token revoked successfully" });
    }

    [Authorize]
    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        var refreshToken = Request.Cookies["refreshToken"];

        if (!string.IsNullOrEmpty(refreshToken))
        {
            var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            var user = await _context.Users
                .Include(u => u.RefreshTokens)
                .FirstOrDefaultAsync(u => u.Id == userId);

            if (user != null)
            {
                var token = user.RefreshTokens?.FirstOrDefault(t => t.Token == refreshToken);
                if (token != null && token.IsActive)
                {
                    token.RevokedAt = DateTime.UtcNow;
                    token.RevokedByIp = GetIpAddress();
                    token.ReasonRevoked = "Logout";
                    await _context.SaveChangesAsync();
                }
            }
        }

        // Clear cookie
        Response.Cookies.Delete("refreshToken");

        return Ok(new { message = "Logged out successfully" });
    }

    // Helper methods
    private void SetRefreshTokenCookie(string token)
    {
        var cookieOptions = new CookieOptions
        {
            HttpOnly = true,
            Expires = DateTime.UtcNow.AddDays(7),
            Secure = true, // Use only with HTTPS
            SameSite = SameSiteMode.Strict,
            IsEssential = true
        };

        Response.Cookies.Append("refreshToken", token, cookieOptions);
    }

    private string GetIpAddress()
    {
        if (Request.Headers.ContainsKey("X-Forwarded-For"))
            return Request.Headers["X-Forwarded-For"].ToString().Split(',')[0].Trim();

        return HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private void RemoveOldRefreshTokens(ApplicationUser user)
    {
        if (user.RefreshTokens == null) return;

        user.RefreshTokens.RemoveAll(t =>
            !t.IsActive &&
            t.CreatedAt.AddDays(30) <= DateTime.UtcNow);
    }
}
