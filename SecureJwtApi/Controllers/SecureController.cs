using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace SecureJwtApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize] // Requires authentication for all endpoints
public class SecureController : ControllerBase
{
    // Accessible by any authenticated user
    [HttpGet("user-data")]
    public IActionResult GetUserData()
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        var username = User.FindFirst(ClaimTypes.Name)?.Value;
        var email = User.FindFirst(ClaimTypes.Email)?.Value;

        return Ok(new
        {
            message = "This is protected data",
            userId,
            username,
            email
        });
    }

    // Only accessible by users with "Admin" role
    [HttpGet("admin-only")]
    [Authorize(Roles = "Admin")]
    public IActionResult GetAdminData()
    {
        return Ok(new { message = "This endpoint is only accessible by administrators" });
    }

    // Accessible by users with either "Admin" or "Manager" role
    [HttpGet("admin-or-manager")]
    [Authorize(Roles = "Admin,Manager")]
    public IActionResult GetAdminOrManagerData()
    {
        return Ok(new { message = "This endpoint is accessible by admins or managers" });
    }

    // Claims-based authorization
    [HttpGet("premium-content")]
    [Authorize(Policy = "PremiumUser")]
    public IActionResult GetPremiumContent()
    {
        return Ok(new { message = "Premium content for subscribed users" });
    }
}
