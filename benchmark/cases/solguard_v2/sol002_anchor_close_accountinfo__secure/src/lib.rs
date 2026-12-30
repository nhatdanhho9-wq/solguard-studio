use anchor_lang::prelude::*;
#[program]
pub mod close_info_secure {
    use super::*;
    pub fn close(_ctx: Context<Close>) -> Result<()> { Ok(()) }
}
#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut, close = destination)]
    pub account: Account<'info, Data>,
    /// CHECK: lamport recipient of Anchor `close = destination`
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
#[account]
pub struct Data { pub data: u64 }
