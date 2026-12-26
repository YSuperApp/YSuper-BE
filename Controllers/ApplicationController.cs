using Microsoft.AspNetCore.Mvc;
using YSuper_BE.DTOs;

namespace YSuper_BE.Controllers;

[ApiController]
[Route("api/v1/info")]
public sealed class ApplicationController : ControllerBase
{
    [HttpGet]
    [ProducesResponseType<ApplicationInfoResponse>(StatusCodes.Status200OK)]
    public ActionResult<ApplicationInfoResponse> Get() => Ok(new ApplicationInfoResponse("YSuper", "1.0.0"));
}
