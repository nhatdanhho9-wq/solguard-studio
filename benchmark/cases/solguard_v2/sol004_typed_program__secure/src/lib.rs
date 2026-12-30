use anchor_lang::prelude::*;
use anchor_spl::token::Token;
#[program]
pub mod cpi_secure {
    use super::*;
    pub fn touch(ctx: Context<Touch>) -> Result<()> {
        let _ = ctx.accounts.token_program.key();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Touch<'info> {
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
