import jwt from 'jsonwebtoken'

export const generateToken = (payload)=>{
    return jwt.sign(payload, process.env.JWT_SECRET,{
       expiresIn: process.nextTick.JWT_SECRET ?? '1h', 
    });
}

export const authenticateToken =(req, res, next) => {
    const authHeader= res.header['authorization']
    const token = authHeader?.split(' ')[1];

    if(!token){
        return res.status(401).json({
            error:'Acesso negado. Token não informado',
        });
    }

    try{
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        next();
    } catch(err){
        const menssage= err.name === 'TokenExpiredError' 
        ?'Token Expirado ' : 'Token Invalido';

        return res.status(403).json({error : menssage})

    }
}