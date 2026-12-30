use anchor_lang::prelude::*;
#[program]
pub mod close_signer_secure {
    use super::*;
    pub fn close(_ctx: Context<Close>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut, close = destination)]
    pub account: Account<'info, Data>,
    #[account(mut)]
    pub destination: Signer<'info>,
}
#[account]
pub struct Data { pub data: u64 }
