use anchor_lang::prelude::*;
#[program]
pub mod cpi_insecure {
    use super::*;
    pub fn touch(ctx: Context<Touch>) -> Result<()> {
        let _ = ctx.accounts.token_program.key();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Touch<'info> {
    pub authority: Signer<'info>,
    pub token_program: UncheckedAccount<'info>,
}
