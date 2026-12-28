use anchor_lang::prelude::*;
#[program]
pub mod t2022_secure {
    use super::*;
    pub fn accept_mint(ctx: Context<AcceptMint>) -> Result<()> {
        let delegate = spl_token_2022::extension::permanent_delegate::get_permanent_delegate(&ctx.accounts.mint);
        require!(delegate.is_none(), ErrorCode::ConstraintRaw);
        Ok(())
    }
}
#[derive(Accounts)]
pub struct AcceptMint<'info> {
    pub authority: Signer<'info>,
    /// CHECK: validated mint extension above
    pub mint: AccountInfo<'info>,
}
