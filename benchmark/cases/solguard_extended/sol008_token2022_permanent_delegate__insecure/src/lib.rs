use anchor_lang::prelude::*;
#[program]
pub mod t2022_insecure {
    use super::*;
    pub fn accept_mint(ctx: Context<AcceptMint>) -> Result<()> {
        let _ext = spl_token_2022::extension::permanent_delegate::get_permanent_delegate(&ctx.accounts.mint);
        Ok(())
    }
}
#[derive(Accounts)]
pub struct AcceptMint<'info> {
    pub authority: Signer<'info>,
    /// CHECK: mint read only
    pub mint: AccountInfo<'info>,
}
